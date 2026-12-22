package io.cdpi.trustregistry.service;

import io.cdpi.trustregistry.domain.AuthorizationStatus;
import io.cdpi.trustregistry.domain.Issuer;
import io.cdpi.trustregistry.domain.IssuerStatus;
import io.cdpi.trustregistry.domain.ReasonCode;
import io.cdpi.trustregistry.repository.AuthorizationRepository;
import io.cdpi.trustregistry.repository.IssuerRepository;
import java.time.Instant;
import java.util.Optional;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;

@Service
public class AuthorizationDecisionCache {

    private final IssuerRepository issuers;
    private final AuthorizationRepository authorizations;

    public AuthorizationDecisionCache(IssuerRepository issuers, AuthorizationRepository authorizations) {
        this.issuers = issuers;
        this.authorizations = authorizations;
    }

    /**
     * The instant is truncated by the caller to seconds and included in the key.
     * One-second expiry bounds staleness for out-of-band database updates; admin writes evict immediately.
     */
    @Cacheable(cacheNames = "authorization-decisions",
        key = "#issuerId + '|' + #credentialType + '|' + #at.getEpochSecond()")
    public ReasonCode evaluate(String issuerId, String credentialType, Instant at) {
        Optional<Issuer> issuerResult = issuers.findByDid(issuerId);
        if (issuerResult.isEmpty()) {
            return ReasonCode.ISSUER_NOT_FOUND;
        }
        Issuer issuer = issuerResult.get();
        if (issuer.getStatus() != IssuerStatus.ACTIVE) {
            return ReasonCode.ISSUER_INACTIVE;
        }
        if (issuer.getValidFrom() != null && at.isBefore(issuer.getValidFrom())) {
            return ReasonCode.ISSUER_NOT_YET_VALID;
        }
        if (issuer.getValidUntil() != null && !at.isBefore(issuer.getValidUntil())) {
            return ReasonCode.ISSUER_EXPIRED;
        }

        var authorization = authorizations.findByIssuerIdAndCredentialType(issuer.getId(), credentialType);
        if (authorization.isEmpty()) {
            return ReasonCode.CREDENTIAL_TYPE_NOT_AUTHORIZED;
        }
        var entry = authorization.get();
        if (entry.getStatus() != AuthorizationStatus.ACTIVE) {
            return ReasonCode.AUTHORIZATION_REVOKED;
        }
        if (entry.getValidFrom() != null && at.isBefore(entry.getValidFrom())) {
            return ReasonCode.AUTHORIZATION_NOT_YET_VALID;
        }
        if (entry.getValidUntil() != null && !at.isBefore(entry.getValidUntil())) {
            return ReasonCode.AUTHORIZATION_EXPIRED;
        }
        return ReasonCode.ISSUER_AUTHORIZED;
    }
}
