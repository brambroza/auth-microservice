package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/brambroza/auth-microservice/internal/secret"
	"github.com/brambroza/auth-microservice/internal/store"
	"github.com/brambroza/auth-microservice/internal/token"
	"github.com/brambroza/auth-microservice/internal/totp"
)

// The /v1/ext endpoints lend TOTP to a trusted backend ("service client") whose
// users and passwords live elsewhere. The backend authenticates with HTTP Basic
// (client name + secret from AUTH_SERVICE_CLIENTS) and names its own user in
// "subject". It must have authenticated that user itself before calling.
//
// Proof of a passed second factor is a step-up token: ES256, signed with the
// same keys as access tokens, but with audience "<aud>:step-up", no roles and
// no session, so it cannot be used as an access token anywhere.

type serviceHandler func(w http.ResponseWriter, r *http.Request, client string)

// service authenticates a service client. With no clients configured the
// endpoints do not exist.
func (s *Server) service(h serviceHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(s.cfg.ServiceClients) == 0 {
			fail(w, http.StatusNotFound, "not_found", "service clients are not configured")
			return
		}
		name, sec, ok := r.BasicAuth()
		want, known := s.cfg.ServiceClients[name]
		got := sha256.Sum256([]byte(sec))
		// Compare even for an unknown name so timing does not reveal which names exist.
		if !known {
			want = make([]byte, sha256.Size)
		}
		match := subtle.ConstantTimeCompare(got[:], want) == 1
		if !ok || !known || !match {
			if !s.lim.allow("svc:"+s.clientIP(r), 30, time.Minute, s.now()) {
				fail(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, try again shortly")
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="service"`)
			fail(w, http.StatusUnauthorized, "unauthorized", "service credentials are missing or wrong")
			return
		}
		h(w, r, name)
	})
}

var (
	// subjectRe accepts the caller's own user key, e.g. "CMP01:somchai".
	subjectRe = regexp.MustCompile(`^[A-Za-z0-9._:@|/-]{1,200}$`)
	// purposeRe accepts an action name, e.g. "vault.reveal:8f2c...".
	purposeRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,160}$`)
)

type extIn struct {
	Subject string `json:"subject"`
	// Label is what the authenticator app shows next to the code.
	Label   string `json:"label"`
	Code    string `json:"code"`
	Method  string `json:"method"`
	Purpose string `json:"purpose"`
}

// extDecode reads the body and validates the subject, which every endpoint needs.
func extDecode(w http.ResponseWriter, r *http.Request, in *extIn) bool {
	if !decode(w, r, in) {
		return false
	}
	in.Subject = strings.TrimSpace(in.Subject)
	if !subjectRe.MatchString(in.Subject) {
		fail(w, http.StatusBadRequest, "bad_request", "subject is required (letters, digits and . _ : @ | / -, up to 200 characters)")
		return false
	}
	return true
}

func (s *Server) extAudit(r *http.Request, event, client, subject string, extra map[string]any) {
	detail := map[string]any{"client": client, "subject": subject}
	for k, v := range extra {
		detail[k] = v
	}
	s.audit(r, event, "", nil, detail)
}

func (s *Server) extLimited(w http.ResponseWriter, client, subject string) bool {
	if s.lim.allow("ext:"+client+":"+subject, 10, time.Minute, s.now()) {
		return false
	}
	fail(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, try again shortly")
	return true
}

func (s *Server) extLocked(w http.ResponseWriter, sub store.ExtSubject) bool {
	if sub.LockedUntil == nil || !sub.LockedUntil.After(s.now()) {
		return false
	}
	fail(w, http.StatusTooManyRequests, "account_locked", "too many failed attempts, try again later")
	return true
}

// extCheckTOTP verifies a code against a confirmed secret and spends its time step.
func (s *Server) extCheckTOTP(ctx context.Context, subjectID, code string) (enrolled, ok bool, err error) {
	f, err := s.st.ExtTOTP(ctx, subjectID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !f.Confirmed) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	sec, err := s.box.Open(f.SecretEnc, "ext-totp:"+subjectID)
	if err != nil {
		return true, false, err
	}
	step, match := totp.Match(string(sec), code, s.now())
	if !match {
		return true, false, nil
	}
	ok, err = s.st.UseExtTOTPStep(ctx, subjectID, step, false)
	return true, ok, err
}

// extStatus reports whether the subject has an active second factor.
func (s *Server) extStatus(w http.ResponseWriter, r *http.Request, client string) {
	var in extIn
	if !extDecode(w, r, &in) {
		return
	}
	ctx := r.Context()
	out := map[string]any{"enrolled": false, "recovery_codes_left": 0, "locked": false}
	sub, err := s.st.ExtSubjectByKey(ctx, client, in.Subject)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, out)
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	f, err := s.st.ExtTOTP(ctx, sub.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	left, err := s.st.ExtRecoveryCodesLeft(ctx, sub.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out["enrolled"] = f.Confirmed
	out["recovery_codes_left"] = left
	out["locked"] = sub.LockedUntil != nil && sub.LockedUntil.After(s.now())
	writeJSON(w, http.StatusOK, out)
}

// extEnroll creates an unconfirmed secret. Nothing counts as a second factor
// until extActivate accepts the first code.
func (s *Server) extEnroll(w http.ResponseWriter, r *http.Request, client string) {
	var in extIn
	if !extDecode(w, r, &in) {
		return
	}
	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = in.Subject
	}
	if len(label) > 100 {
		fail(w, http.StatusBadRequest, "bad_request", "label must be 100 characters or fewer")
		return
	}
	ctx := r.Context()
	sub, err := s.st.EnsureExtSubject(ctx, client, in.Subject)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	sec := totp.NewSecret()
	err = s.st.CreatePendingExtTOTP(ctx, sub.ID, s.box.Seal([]byte(sec), "ext-totp:"+sub.ID))
	if errors.Is(err, store.ErrConflict) {
		fail(w, http.StatusConflict, "already_enabled", "two-factor authentication is already enabled")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.extAudit(r, "ext.mfa.enroll_started", client, in.Subject, nil)
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      sec,
		"otpauth_url": totp.URI(s.cfg.Audience, label, sec),
	})
}

func (s *Server) extActivate(w http.ResponseWriter, r *http.Request, client string) {
	var in extIn
	if !extDecode(w, r, &in) {
		return
	}
	if s.extLimited(w, client, in.Subject) {
		return
	}
	ctx := r.Context()
	sub, err := s.st.ExtSubjectByKey(ctx, client, in.Subject)
	var f store.ExtFactor
	if err == nil {
		f, err = s.st.ExtTOTP(ctx, sub.ID)
	}
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusConflict, "not_enrolled", "start enrollment first")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if f.Confirmed {
		fail(w, http.StatusConflict, "already_enabled", "two-factor authentication is already enabled")
		return
	}
	sec, err := s.box.Open(f.SecretEnc, "ext-totp:"+sub.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	step, ok := totp.Match(string(sec), in.Code, s.now())
	if ok {
		if ok, err = s.st.UseExtTOTPStep(ctx, sub.ID, step, true); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	if !ok {
		fail(w, http.StatusUnauthorized, "invalid_code", "the code is incorrect")
		return
	}
	plain, hashes := newRecoveryCodes()
	if err := s.st.ReplaceExtRecoveryCodes(ctx, sub.ID, hashes); err != nil {
		s.internal(w, r, err)
		return
	}
	s.extAudit(r, "ext.mfa.enabled", client, in.Subject, nil)
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": plain})
}

// extStepUp verifies a code and returns a short-lived step-up token bound to
// one purpose. The caller decides what the purpose unlocks and should refuse a
// token whose purpose does not match the action being performed.
func (s *Server) extStepUp(w http.ResponseWriter, r *http.Request, client string) {
	var in extIn
	if !extDecode(w, r, &in) {
		return
	}
	if !purposeRe.MatchString(in.Purpose) {
		fail(w, http.StatusBadRequest, "bad_request", "purpose is required (letters, digits and . _ : -, up to 160 characters)")
		return
	}
	if in.Method == "" {
		in.Method = "totp"
	}
	if in.Method != "totp" && in.Method != "recovery_code" {
		fail(w, http.StatusBadRequest, "bad_request", "method must be totp or recovery_code")
		return
	}
	if s.extLimited(w, client, in.Subject) {
		return
	}
	ctx := r.Context()
	sub, err := s.st.ExtSubjectByKey(ctx, client, in.Subject)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusConflict, "not_enrolled", "two-factor authentication is not enabled")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if s.extLocked(w, sub) {
		s.extAudit(r, "ext.step_up.failed", client, in.Subject, map[string]any{"reason": "locked", "purpose": in.Purpose})
		return
	}

	var ok bool
	amr := []string{"otp", "mfa"}
	if in.Method == "totp" {
		var enrolled bool
		enrolled, ok, err = s.extCheckTOTP(ctx, sub.ID, in.Code)
		if err == nil && !enrolled {
			fail(w, http.StatusConflict, "not_enrolled", "two-factor authentication is not enabled")
			return
		}
	} else {
		amr = []string{"rc", "mfa"}
		// A recovery code only counts while a confirmed factor exists.
		var f store.ExtFactor
		f, err = s.st.ExtTOTP(ctx, sub.ID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !f.Confirmed) {
			fail(w, http.StatusConflict, "not_enrolled", "two-factor authentication is not enabled")
			return
		}
		if err == nil {
			ok, err = s.st.UseExtRecoveryCode(ctx, sub.ID, secret.Hash(normalizeRecoveryCode(in.Code)))
		}
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		if err := s.st.RecordExtFailure(ctx, sub.ID, s.cfg.MaxFailedLogins, s.cfg.LockDuration); err != nil {
			s.internal(w, r, err)
			return
		}
		s.extAudit(r, "ext.step_up.failed", client, in.Subject, map[string]any{"reason": "invalid_code", "method": in.Method, "purpose": in.Purpose})
		fail(w, http.StatusUnauthorized, "invalid_code", "the code is incorrect")
		return
	}
	if err := s.st.ResetExtFailures(ctx, sub.ID); err != nil {
		s.internal(w, r, err)
		return
	}

	now := s.now()
	claims := token.Claims{AMR: amr, AuthTime: now.Unix(), Client: client, Purpose: in.Purpose}
	claims.Subject = in.Subject
	tok, err := s.tok.IssueStepUp(claims, now, s.cfg.StepUpTTL)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	left, err := s.st.ExtRecoveryCodesLeft(ctx, sub.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.extAudit(r, "ext.step_up.ok", client, in.Subject, map[string]any{"method": in.Method, "purpose": in.Purpose})
	writeJSON(w, http.StatusOK, map[string]any{
		"step_up_token":       tok,
		"expires_in":          int(s.cfg.StepUpTTL.Seconds()),
		"auth_time":           now.Unix(),
		"amr":                 amr,
		"recovery_codes_left": left,
	})
}

// extRecoveryRegenerate replaces the recovery codes. It needs a current TOTP code.
func (s *Server) extRecoveryRegenerate(w http.ResponseWriter, r *http.Request, client string) {
	var in extIn
	if !extDecode(w, r, &in) {
		return
	}
	if s.extLimited(w, client, in.Subject) {
		return
	}
	ctx := r.Context()
	sub, err := s.st.ExtSubjectByKey(ctx, client, in.Subject)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusConflict, "not_enrolled", "two-factor authentication is not enabled")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if s.extLocked(w, sub) {
		return
	}
	enrolled, ok, err := s.extCheckTOTP(ctx, sub.ID, in.Code)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !enrolled {
		fail(w, http.StatusConflict, "not_enrolled", "two-factor authentication is not enabled")
		return
	}
	if !ok {
		if err := s.st.RecordExtFailure(ctx, sub.ID, s.cfg.MaxFailedLogins, s.cfg.LockDuration); err != nil {
			s.internal(w, r, err)
			return
		}
		fail(w, http.StatusUnauthorized, "invalid_code", "the code is incorrect")
		return
	}
	plain, hashes := newRecoveryCodes()
	if err := s.st.ReplaceExtRecoveryCodes(ctx, sub.ID, hashes); err != nil {
		s.internal(w, r, err)
		return
	}
	s.extAudit(r, "ext.mfa.recovery_codes.regenerated", client, in.Subject, nil)
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": plain})
}

// extReset removes a subject's second factor (lost phone). No code is asked
// for: the calling backend is responsible for letting only its own
// administrators reach this, and should pass who did it in "label".
func (s *Server) extReset(w http.ResponseWriter, r *http.Request, client string) {
	var in extIn
	if !extDecode(w, r, &in) {
		return
	}
	actor := strings.TrimSpace(in.Label)
	if len(actor) > 200 {
		fail(w, http.StatusBadRequest, "bad_request", "label must be 200 characters or fewer")
		return
	}
	ctx := r.Context()
	sub, err := s.st.ExtSubjectByKey(ctx, client, in.Subject)
	if errors.Is(err, store.ErrNotFound) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.st.DeleteExtMFA(ctx, sub.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.extAudit(r, "ext.mfa.reset", client, in.Subject, map[string]any{"actor": actor})
	w.WriteHeader(http.StatusNoContent)
}
