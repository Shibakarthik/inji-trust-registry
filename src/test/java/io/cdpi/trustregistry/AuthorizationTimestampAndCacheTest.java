package io.cdpi.trustregistry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import io.cdpi.trustregistry.config.SecurityConfig;
import io.cdpi.trustregistry.domain.ReasonCode;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.CacheManager;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

class AuthorizationTimestampAndCacheTest extends AbstractPostgresTest {
    @Autowired
    CacheManager cacheManager;

    private static final String DID = "did:web:timestamp.example:issuer";
    private static final Instant CACHE_TEST_INSTANT = Instant.parse("2030-01-01T00:00:00Z");
    private static final String CACHE_KEY = DID + "|FarmerCredential|2030-01-01T00:00:00Z";

    private static final RequestPostProcessor ADMIN = request -> {
        var authenticated = httpBasic(ADMIN_USER, ADMIN_PASSWORD).postProcessRequest(request);
        authenticated.addHeader(SecurityConfig.ADMIN_REQUEST_HEADER, SecurityConfig.ADMIN_REQUEST_HEADER_VALUE);
        return authenticated;
    };

    private void createIssuer(String validFrom, String validUntil) throws Exception {
        mvc.perform(post("/v1/admin/issuers").with(ADMIN).contentType(MediaType.APPLICATION_JSON)
            .content("{\"did\":\"" + DID + "\",\"displayName\":\"Timestamp issuer\","
                + "\"validFrom\":" + validFrom + ",\"validUntil\":" + validUntil + "}"))
            .andExpect(status().isCreated());
    }

    private void createAuthorization(String validFrom, String validUntil) throws Exception {
        mvc.perform(post("/v1/admin/issuers/{id}/authorizations", DID).with(ADMIN)
            .contentType(MediaType.APPLICATION_JSON)
            .content("{\"credentialType\":\"FarmerCredential\",\"validFrom\":" + validFrom
                + ",\"validUntil\":" + validUntil + "}"))
            .andExpect(status().isCreated());
    }

    private void checkAt(Instant at, boolean allowed, String reason) throws Exception {
        mvc.perform(get("/v1/authorizations/check")
                .param("issuerId", DID).param("credentialType", "FarmerCredential").param("at", at.toString()))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.authorised").value(allowed))
            .andExpect(jsonPath("$.reason").value(reason))
            .andExpect(jsonPath("$.evaluatedAt").value(at.toString()));
    }

    @Test
    void issuerValidityIsInclusiveAtStartAndExclusiveAtEnd() throws Exception {
        Instant from = Instant.parse("2030-01-01T00:00:00Z");
        Instant until = Instant.parse("2030-02-01T00:00:00Z");
        createIssuer("\"" + from + "\"", "\"" + until + "\"");
        createAuthorization("null", "null");

        checkAt(from.minusSeconds(1), false, "ISSUER_NOT_YET_VALID");
        checkAt(from, true, "ISSUER_AUTHORIZED");
        checkAt(until.minusSeconds(1), true, "ISSUER_AUTHORIZED");
        checkAt(until, false, "ISSUER_EXPIRED");
    }

    @Test
    void authorizationValidityIsInclusiveAtStartAndExclusiveAtEnd() throws Exception {
        Instant from = Instant.parse("2030-01-01T00:00:00.500Z");
        Instant until = Instant.parse("2030-02-01T00:00:00Z");
        createIssuer("null", "null");
        createAuthorization("\"" + from + "\"", "\"" + until + "\"");

        checkAt(from.minusMillis(1), false, "AUTHORIZATION_NOT_YET_VALID");
        checkAt(from, true, "ISSUER_AUTHORIZED");
        checkAt(until, false, "AUTHORIZATION_EXPIRED");
    }

    @Test
    void optionalAtDefaultsToCurrentTimeAndMalformedAtIsBadRequest() throws Exception {
        createIssuer("null", "null");
        createAuthorization("null", "null");
        mvc.perform(get("/v1/authorizations/check").param("issuerId", DID)
                .param("credentialType", "FarmerCredential"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.evaluatedAt").isNotEmpty())
            .andExpect(jsonPath("$.authorised").value(true));
        mvc.perform(get("/v1/authorizations/check").param("issuerId", DID)
                .param("credentialType", "FarmerCredential").param("at", "not-a-timestamp"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.authorised").doesNotExist());
    }

    @Test
    void cacheIsInvalidatedAfterIssuerDeactivationAndAuthorizationRevocation() throws Exception {
        createIssuer("null", "null");
        createAuthorization("null", "null");

        checkAt(CACHE_TEST_INSTANT, true, "ISSUER_AUTHORIZED");
        assertNotNull(cacheManager.getCache("authorization-decisions").get(CACHE_KEY));
        assertEquals(ReasonCode.ISSUER_AUTHORIZED, cacheManager.getCache("authorization-decisions").get(CACHE_KEY).get());

        mvc.perform(patch("/v1/admin/issuers/{id}/status", DID).with(ADMIN)
                .contentType(MediaType.APPLICATION_JSON).content("{\"status\":\"INACTIVE\"}"))
            .andExpect(status().isOk());
        checkAt(CACHE_TEST_INSTANT, false, "ISSUER_INACTIVE");
        assertEquals(ReasonCode.ISSUER_INACTIVE, cacheManager.getCache("authorization-decisions").get(CACHE_KEY).get());

        mvc.perform(patch("/v1/admin/issuers/{id}/status", DID).with(ADMIN)
                .contentType(MediaType.APPLICATION_JSON).content("{\"status\":\"ACTIVE\"}"))
            .andExpect(status().isOk());
        checkAt(CACHE_TEST_INSTANT, true, "ISSUER_AUTHORIZED");

        mvc.perform(post("/v1/admin/issuers/{id}/authorizations/{t}/revoke", DID, "FarmerCredential").with(ADMIN))
            .andExpect(status().isOk());
        checkAt(CACHE_TEST_INSTANT, false, "AUTHORIZATION_REVOKED");
        assertEquals(ReasonCode.AUTHORIZATION_REVOKED, cacheManager.getCache("authorization-decisions").get(CACHE_KEY).get());
    }

    @Test
    void invalidValidityWindowIsRejected() throws Exception {
        mvc.perform(post("/v1/admin/issuers").with(ADMIN).contentType(MediaType.APPLICATION_JSON)
                .content("{\"did\":\"" + DID + "\",\"displayName\":\"Invalid\","
                    + "\"validFrom\":\"2030-02-01T00:00:00Z\",\"validUntil\":\"2030-01-01T00:00:00Z\"}"))
            .andExpect(status().isBadRequest());
    }
}
