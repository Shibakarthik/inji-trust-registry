-- Apply to existing Trust Registry databases before deploying the timestamp-aware application.
ALTER TABLE trust.issuer
    ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS valid_until TIMESTAMPTZ NULL;

ALTER TABLE trust.issuer_credential_authorization
    ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS valid_until TIMESTAMPTZ NULL;

ALTER TABLE trust.issuer DROP CONSTRAINT IF EXISTS ck_issuer_status;
ALTER TABLE trust.issuer ADD CONSTRAINT ck_issuer_status
    CHECK (status IN ('ACTIVE', 'INACTIVE', 'SUSPENDED'));

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_issuer_validity_window') THEN
        ALTER TABLE trust.issuer ADD CONSTRAINT ck_issuer_validity_window
            CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ck_authorization_validity_window') THEN
        ALTER TABLE trust.issuer_credential_authorization ADD CONSTRAINT ck_authorization_validity_window
            CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until);
    END IF;
END $$;
