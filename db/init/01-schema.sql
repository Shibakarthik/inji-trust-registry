-- Inji Trust Registry schema. Hibernate runs ddl-auto=validate; this script owns the schema.
CREATE SCHEMA IF NOT EXISTS trust;

CREATE TABLE trust.issuer (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    did VARCHAR(512) NOT NULL,
    display_name VARCHAR(255) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    valid_from TIMESTAMPTZ NULL,
    valid_until TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_issuer_did UNIQUE (did),
    CONSTRAINT ck_issuer_status CHECK (status IN ('ACTIVE', 'INACTIVE', 'SUSPENDED')),
    CONSTRAINT ck_issuer_validity_window CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until)
);

CREATE TABLE trust.issuer_credential_authorization (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issuer_id BIGINT NOT NULL REFERENCES trust.issuer (id) ON DELETE RESTRICT,
    credential_type VARCHAR(128) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    valid_from TIMESTAMPTZ NULL,
    valid_until TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_issuer_credential_type UNIQUE (issuer_id, credential_type),
    CONSTRAINT ck_authorization_status CHECK (status IN ('ACTIVE', 'REVOKED')),
    CONSTRAINT ck_authorization_validity_window CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until)
);

CREATE INDEX idx_authorization_credential_type ON trust.issuer_credential_authorization (credential_type);

CREATE OR REPLACE FUNCTION trust.set_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_issuer_updated_at BEFORE UPDATE ON trust.issuer
    FOR EACH ROW EXECUTE FUNCTION trust.set_updated_at();
CREATE TRIGGER trg_authorization_updated_at BEFORE UPDATE ON trust.issuer_credential_authorization
    FOR EACH ROW EXECUTE FUNCTION trust.set_updated_at();
