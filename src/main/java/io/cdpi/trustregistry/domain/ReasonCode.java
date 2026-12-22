package io.cdpi.trustregistry.domain;

import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = """
    Machine-readable authorisation decision reason.
    ISSUER_AUTHORIZED means the issuer and authorisation are active at the requested instant.
    ISSUER_SUSPENDED identifies an explicitly suspended issuer. All other codes deny authorisation.
    """)
public enum ReasonCode {
    ISSUER_AUTHORIZED,
    ISSUER_NOT_FOUND,
    ISSUER_INACTIVE,
    ISSUER_SUSPENDED,
    ISSUER_NOT_YET_VALID,
    ISSUER_EXPIRED,
    CREDENTIAL_TYPE_NOT_AUTHORIZED,
    AUTHORIZATION_REVOKED,
    AUTHORIZATION_NOT_YET_VALID,
    AUTHORIZATION_EXPIRED
}
