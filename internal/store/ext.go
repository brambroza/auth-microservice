package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---------- external subjects (users owned by another system) ----------

// ExtSubject is one user of a service client, identified by that client's own key.
type ExtSubject struct {
	ID          string
	LockedUntil *time.Time
}

// EnsureExtSubject returns the subject row, creating it on first use.
func (s *Store) EnsureExtSubject(ctx context.Context, client, subject string) (ExtSubject, error) {
	var x ExtSubject
	err := s.pool.QueryRow(ctx,
		`INSERT INTO ext_subjects (client, subject) VALUES ($1, $2)
		 ON CONFLICT (client, subject) DO UPDATE SET client = EXCLUDED.client
		 RETURNING id::text, locked_until`, client, subject).Scan(&x.ID, &x.LockedUntil)
	return x, err
}

// ExtSubjectByKey looks a subject up without creating it.
func (s *Store) ExtSubjectByKey(ctx context.Context, client, subject string) (ExtSubject, error) {
	var x ExtSubject
	err := s.pool.QueryRow(ctx,
		`SELECT id::text, locked_until FROM ext_subjects WHERE client = $1 AND subject = $2`,
		client, subject).Scan(&x.ID, &x.LockedUntil)
	return x, notFound(err)
}

// RecordExtFailure counts a wrong code and locks the subject once the limit is
// reached. The counter restarts after a lock.
func (s *Store) RecordExtFailure(ctx context.Context, id string, max int, lockFor time.Duration) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE ext_subjects SET
		   locked_until    = CASE WHEN failed_attempts + 1 >= $2 THEN now() + make_interval(secs => $3) ELSE locked_until END,
		   failed_attempts = CASE WHEN failed_attempts + 1 >= $2 THEN 0 ELSE failed_attempts + 1 END
		 WHERE id = $1`, id, max, lockFor.Seconds())
	return err
}

func (s *Store) ResetExtFailures(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE ext_subjects SET failed_attempts = 0, locked_until = NULL
		 WHERE id = $1 AND (failed_attempts <> 0 OR locked_until IS NOT NULL)`, id)
	return err
}

// ExtFactor is a subject's TOTP secret, pending or confirmed.
type ExtFactor struct {
	SecretEnc []byte
	Confirmed bool
}

func (s *Store) ExtTOTP(ctx context.Context, subjectID string) (ExtFactor, error) {
	var f ExtFactor
	err := s.pool.QueryRow(ctx,
		`SELECT secret_enc, confirmed_at IS NOT NULL FROM ext_totp WHERE subject_id = $1`,
		subjectID).Scan(&f.SecretEnc, &f.Confirmed)
	return f, notFound(err)
}

// CreatePendingExtTOTP stores a new unconfirmed secret, replacing an earlier
// unconfirmed one. It returns ErrConflict if TOTP is already active.
func (s *Store) CreatePendingExtTOTP(ctx context.Context, subjectID string, secretEnc []byte) error {
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO ext_totp (subject_id, secret_enc) VALUES ($1, $2)
		 ON CONFLICT (subject_id) DO UPDATE
		   SET secret_enc = EXCLUDED.secret_enc, last_used_step = 0, created_at = now()
		   WHERE ext_totp.confirmed_at IS NULL`, subjectID, secretEnc)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// UseExtTOTPStep records a time step as spent. It returns false if this step,
// or a later one, was already used, which blocks replay of an observed code.
func (s *Store) UseExtTOTPStep(ctx context.Context, subjectID string, step int64, confirm bool) (bool, error) {
	q := `UPDATE ext_totp SET last_used_step = $2, last_used_at = now() WHERE subject_id = $1 AND last_used_step < $2 AND confirmed_at IS NOT NULL`
	if confirm {
		q = `UPDATE ext_totp SET last_used_step = $2, last_used_at = now(), confirmed_at = now() WHERE subject_id = $1 AND last_used_step < $2 AND confirmed_at IS NULL`
	}
	tag, err := s.pool.Exec(ctx, q, subjectID, step)
	return tag.RowsAffected() == 1, err
}

func (s *Store) ReplaceExtRecoveryCodes(ctx context.Context, subjectID string, hashes [][]byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM ext_recovery_codes WHERE subject_id = $1`, subjectID); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := tx.Exec(ctx, `INSERT INTO ext_recovery_codes (subject_id, code_hash) VALUES ($1, $2)`, subjectID, h); err != nil {
				return err
			}
		}
		return nil
	})
}

// UseExtRecoveryCode spends a code. Each code works once.
func (s *Store) UseExtRecoveryCode(ctx context.Context, subjectID string, hash []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE ext_recovery_codes SET used_at = now() WHERE subject_id = $1 AND code_hash = $2 AND used_at IS NULL`,
		subjectID, hash)
	return tag.RowsAffected() == 1, err
}

func (s *Store) ExtRecoveryCodesLeft(ctx context.Context, subjectID string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM ext_recovery_codes WHERE subject_id = $1 AND used_at IS NULL`, subjectID).Scan(&n)
	return n, err
}

// DeleteExtMFA removes a subject's second factor and recovery codes, and clears any lock.
func (s *Store) DeleteExtMFA(ctx context.Context, subjectID string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM ext_totp WHERE subject_id = $1`, subjectID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM ext_recovery_codes WHERE subject_id = $1`, subjectID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE ext_subjects SET failed_attempts = 0, locked_until = NULL WHERE id = $1`, subjectID)
		return err
	})
}
