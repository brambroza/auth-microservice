package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/brambroza/auth-microservice/internal/config"
)

const (
	testClient       = "coreapi"
	testClientSecret = "0123456789abcdef0123456789abcdef-test"
	testSubject      = "CMP01:somchai"
)

func withServiceClient(c *config.Config) {
	sum := sha256.Sum256([]byte(testClientSecret))
	c.ServiceClients = map[string][]byte{testClient: sum[:]}
	c.StepUpTTL = 5 * time.Minute
}

// svc calls an /v1/ext endpoint with HTTP Basic service credentials.
func (e *env) svc(path, client, secret string, body any) (int, map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", e.ts.URL+path, bytes.NewReader(b))
	if client != "" {
		req.SetBasicAuth(client, secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			e.t.Fatalf("POST %s: non-JSON response %q", path, raw)
		}
	}
	return resp.StatusCode, out
}

func (e *env) ext(path string, body map[string]any) (int, map[string]any) {
	e.t.Helper()
	if _, ok := body["subject"]; !ok {
		body["subject"] = testSubject
	}
	return e.svc(path, testClient, testClientSecret, body)
}

// extEnable enrolls and activates the test subject, returning secret and recovery codes.
func (e *env) extEnable() (string, []any) {
	e.t.Helper()
	code, out := e.ext("/v1/ext/mfa/enroll", map[string]any{"label": "somchai@crm"})
	e.want(200, code, out)
	sec := out["secret"].(string)
	code, out = e.ext("/v1/ext/mfa/activate", map[string]any{"code": e.code(sec)})
	e.want(200, code, out)
	return sec, out["recovery_codes"].([]any)
}

func TestExtRequiresServiceCredentials(t *testing.T) {
	e := newEnv(t, withServiceClient)
	body := map[string]any{"subject": testSubject}

	code, out := e.svc("/v1/ext/mfa/status", "", "", body)
	e.want(401, code, out)
	code, out = e.svc("/v1/ext/mfa/status", testClient, "wrong-secret-wrong-secret-wrong-secret", body)
	e.want(401, code, out)
	code, out = e.svc("/v1/ext/mfa/status", "nobody", testClientSecret, body)
	e.want(401, code, out)

	code, out = e.svc("/v1/ext/mfa/status", testClient, testClientSecret, body)
	e.want(200, code, out)
	if out["enrolled"] != false {
		t.Fatalf("enrolled = %v, want false", out["enrolled"])
	}

	code, out = e.ext("/v1/ext/mfa/status", map[string]any{"subject": "bad subject!"})
	e.want(400, code, out)
}

func TestExtDisabledWithoutClients(t *testing.T) {
	e := newEnv(t, nil)
	code, out := e.svc("/v1/ext/mfa/status", testClient, testClientSecret, map[string]any{"subject": testSubject})
	e.want(404, code, out)
}

func TestExtEnrollStepUpAndReplay(t *testing.T) {
	e := newEnv(t, withServiceClient)

	// No factor yet.
	code, out := e.ext("/v1/ext/mfa/step-up", map[string]any{"code": "123456", "purpose": "vault.reveal:1"})
	e.want(409, code, out)

	// A wrong first code does not activate.
	code, out = e.ext("/v1/ext/mfa/enroll", map[string]any{})
	e.want(200, code, out)
	code, out = e.ext("/v1/ext/mfa/activate", map[string]any{"code": "000000"})
	e.want(401, code, out)
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"code": "000000", "purpose": "vault.reveal:1"})
	e.want(409, code, out)

	sec, recovery := e.extEnable()
	if len(recovery) != recoveryCodeCount {
		t.Fatalf("got %d recovery codes, want %d", len(recovery), recoveryCodeCount)
	}
	code, out = e.ext("/v1/ext/mfa/enroll", map[string]any{})
	e.want(409, code, out)
	code, out = e.ext("/v1/ext/mfa/status", map[string]any{})
	e.want(200, code, out)
	if out["enrolled"] != true || out["recovery_codes_left"].(float64) != recoveryCodeCount {
		t.Fatalf("status = %v", out)
	}

	// The activation code's time step is spent, so the same code cannot step up.
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"code": e.code(sec), "purpose": "vault.reveal:1"})
	e.want(401, code, out)

	// Purpose is mandatory.
	e.advance(time.Minute)
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"code": e.code(sec)})
	e.want(400, code, out)

	used := e.code(sec)
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"code": used, "purpose": "vault.reveal:1"})
	e.want(200, code, out)
	raw := out["step_up_token"].(string)

	c, err := e.srv.tok.VerifyStepUp(raw)
	if err != nil {
		t.Fatalf("verify step-up token: %v", err)
	}
	if c.Subject != testSubject || c.Client != testClient || c.Purpose != "vault.reveal:1" {
		t.Fatalf("claims = %+v", c)
	}
	if len(c.AMR) != 2 || c.AMR[1] != "mfa" || c.AuthTime == 0 || len(c.Roles) != 0 || c.SID != "" {
		t.Fatalf("claims = %+v", c)
	}
	if ttl := c.ExpiresAt.Sub(c.IssuedAt.Time); ttl != 5*time.Minute {
		t.Fatalf("ttl = %v, want 5m", ttl)
	}

	// A step-up token is not an access token.
	if _, err := e.srv.tok.Verify(raw); err == nil {
		t.Fatal("step-up token verified as an access token")
	}
	code, out = e.call("GET", "/v1/me", raw, nil)
	e.want(401, code, out)

	// Replay of the same code is refused.
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"code": used, "purpose": "vault.totp:1"})
	e.want(401, code, out)

	// Another subject of the same client is unaffected by this one's factor.
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"subject": "CMP01:other", "code": used, "purpose": "vault.reveal:1"})
	e.want(409, code, out)
}

func TestExtRecoveryCodeAndReset(t *testing.T) {
	e := newEnv(t, withServiceClient)
	sec, recovery := e.extEnable()
	rc := recovery[0].(string)

	code, out := e.ext("/v1/ext/mfa/step-up", map[string]any{"method": "recovery_code", "code": rc, "purpose": "vault.reveal:1"})
	e.want(200, code, out)
	c, err := e.srv.tok.VerifyStepUp(out["step_up_token"].(string))
	if err != nil || c.AMR[0] != "rc" {
		t.Fatalf("claims = %+v, err = %v", c, err)
	}
	if out["recovery_codes_left"].(float64) != recoveryCodeCount-1 {
		t.Fatalf("recovery_codes_left = %v", out["recovery_codes_left"])
	}
	// Each recovery code works once.
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"method": "recovery_code", "code": rc, "purpose": "vault.reveal:1"})
	e.want(401, code, out)

	// New codes need a current TOTP code and invalidate the old set.
	e.advance(time.Minute)
	code, out = e.ext("/v1/ext/mfa/recovery-codes", map[string]any{"code": e.code(sec)})
	e.want(200, code, out)
	code, out = e.ext("/v1/ext/mfa/step-up", map[string]any{"method": "recovery_code", "code": recovery[1], "purpose": "vault.reveal:1"})
	e.want(401, code, out)

	code, out = e.ext("/v1/ext/mfa/reset", map[string]any{"label": "CMP01:admin"})
	e.want(204, code, out)
	code, out = e.ext("/v1/ext/mfa/status", map[string]any{})
	e.want(200, code, out)
	if out["enrolled"] != false || out["recovery_codes_left"].(float64) != 0 {
		t.Fatalf("status after reset = %v", out)
	}
	// Enrollment can start again after a reset.
	e.extEnable()
}

func TestExtLockout(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		withServiceClient(c)
		c.MaxFailedLogins = 3
	})
	sec, _ := e.extEnable()
	e.advance(time.Minute)

	for range 3 {
		code, out := e.ext("/v1/ext/mfa/step-up", map[string]any{"code": "000000", "purpose": "vault.reveal:1"})
		e.want(401, code, out)
	}
	// Locked now: even the right code is refused.
	code, out := e.ext("/v1/ext/mfa/step-up", map[string]any{"code": e.code(sec), "purpose": "vault.reveal:1"})
	e.want(429, code, out)
	if out["error"] != "account_locked" {
		t.Fatalf("error = %v, want account_locked", out["error"])
	}
	code, out = e.ext("/v1/ext/mfa/status", map[string]any{})
	e.want(200, code, out)
	if out["locked"] != true {
		t.Fatalf("locked = %v, want true", out["locked"])
	}
}
