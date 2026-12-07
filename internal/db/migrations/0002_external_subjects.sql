-- Second factor for people whose account lives in another system.
--
-- A trusted backend (a "service client", e.g. the CRM core API) keeps its own
-- users and passwords and only borrows TOTP from this service. "subject" is the
-- caller's own stable user key; this service never sees that user's password.

CREATE TABLE ext_subjects (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client          text NOT NULL,
    subject         text NOT NULL,
    failed_attempts integer NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (client, subject)
);

-- One TOTP secret per subject. Unconfirmed until the first code is accepted.
CREATE TABLE ext_totp (
    subject_id     uuid PRIMARY KEY REFERENCES ext_subjects (id) ON DELETE CASCADE,
    secret_enc     bytea NOT NULL,
    last_used_step bigint NOT NULL DEFAULT 0,
    confirmed_at   timestamptz,
    last_used_at   timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ext_recovery_codes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_id uuid NOT NULL REFERENCES ext_subjects (id) ON DELETE CASCADE,
    code_hash  bytea NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ext_recovery_codes_subject_idx ON ext_recovery_codes (subject_id);
