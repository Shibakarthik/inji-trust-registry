package io.cdpi.trustregistry.service;

import io.cdpi.trustregistry.domain.ReasonCode;
import io.cdpi.trustregistry.dto.Dtos.AuthorizationCheckResponse;
import io.cdpi.trustregistry.dto.Patterns;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.springframework.stereotype.Service;

@Service
public class AuthorizationCheckService {
    public static final String API_VERSION = "v1";
    private final AuthorizationDecisionCache decisions;
    private final Clock clock;

    public AuthorizationCheckService(AuthorizationDecisionCache decisions, Clock clock) {
        this.decisions = decisions;
        this.clock = clock;
    }

    public AuthorizationCheckResponse check(String issuerId, String credentialType) {
        return check(issuerId, credentialType, null);
    }

    public AuthorizationCheckResponse check(String issuerId, String credentialType, Instant requestedAt) {
        Patterns.requireIssuerId(issuerId);
        Patterns.requireCredentialType(credentialType);
        Instant evaluatedAt = (requestedAt == null ? clock.instant() : requestedAt).truncatedTo(ChronoUnit.SECONDS);
        ReasonCode reason = decisions.evaluate(issuerId, credentialType, evaluatedAt);
        return new AuthorizationCheckResponse(issuerId, credentialType,
            reason == ReasonCode.ISSUER_AUTHORIZED, reason, evaluatedAt, API_VERSION);
    }
}