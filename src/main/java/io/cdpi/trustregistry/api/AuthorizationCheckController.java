package io.cdpi.trustregistry.api;

import io.cdpi.trustregistry.dto.Dtos.AuthorizationCheckResponse;
import io.cdpi.trustregistry.dto.Patterns;
import io.cdpi.trustregistry.service.AuthorizationCheckService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.time.Instant;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/v1/authorizations")
@Tag(name = "Public authorisation check", description = "Read-only, no authentication required")
public class AuthorizationCheckController {
    private final AuthorizationCheckService service;

    public AuthorizationCheckController(AuthorizationCheckService service) {
        this.service = service;
    }

    @GetMapping("/check")
    @SecurityRequirements
    @Operation(operationId = "checkAuthorization",
        summary = "Check issuer authorisation for a credential type at an optional instant",
        description = """
            Public, unauthenticated, read-only API. The optional 'at' parameter is an ISO-8601 instant with offset,
            for example 2026-11-06T08:30:00Z. If omitted, the current UTC instant is used. Caller-supplied fractional seconds are preserved; the default current-time evaluation is rounded down to the second for cache reuse.
            validFrom is inclusive and validUntil is exclusive for both issuer and credential authorisation.
            A policy denial is HTTP 200 with authorised=false and a reason code. Technical failures are 5xx problem
            responses and are never interpreted as an authorisation denial.
            """)
    @ApiResponse(responseCode = "200", description = "Evaluated allow/deny decision",
        content = @Content(mediaType = "application/json",
            schema = @Schema(implementation = AuthorizationCheckResponse.class),
            examples = {
                @ExampleObject(name = "allowed", value = "{\"issuerId\":\"did:web:example.com:issuer\",\"credentialType\":\"FarmerCredential\",\"authorised\":true,\"reason\":\"ISSUER_AUTHORIZED\",\"evaluatedAt\":\"2026-11-06T08:30:00Z\",\"apiVersion\":\"v1\"}"),
                @ExampleObject(name = "expiredIssuer", value = "{\"issuerId\":\"did:web:example.com:issuer\",\"credentialType\":\"FarmerCredential\",\"authorised\":false,\"reason\":\"ISSUER_EXPIRED\",\"evaluatedAt\":\"2026-11-06T08:30:00Z\",\"apiVersion\":\"v1\"}")
            }))
    @ApiResponse(responseCode = "400", description = "Missing, blank or malformed parameters",
        content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "500", description = "Internal error; no authorisation decision was made",
        content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "503", description = "Registry data store unavailable; no decision was made",
        content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
    public AuthorizationCheckResponse check(
            @Parameter(description = "Exact issuer DID", example = "did:web:example.com:issuer", required = true)
            @RequestParam("issuerId") String issuerId,
            @Parameter(description = "Exact credential type", example = "FarmerCredential", required = true)
            @RequestParam("credentialType") String credentialType,
            @Parameter(description = "Optional ISO-8601 instant with UTC offset; defaults to now; fractional seconds are preserved",
                example = "2026-11-06T08:30:00Z")
            @RequestParam(value = "at", required = false) Instant at) {
        Patterns.requireIssuerId(issuerId);
        Patterns.requireCredentialType(credentialType);
        return service.check(issuerId, credentialType, at);
    }
}