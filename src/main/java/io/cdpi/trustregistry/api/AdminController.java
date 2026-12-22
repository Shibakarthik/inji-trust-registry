package io.cdpi.trustregistry.api;

import io.cdpi.trustregistry.domain.AuthorizationStatus;
import io.cdpi.trustregistry.domain.IssuerStatus;
import io.cdpi.trustregistry.dto.Dtos.*;
import io.cdpi.trustregistry.service.RegistryAdminService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/v1/admin")
@Tag(name = "Administration", description = "Requires administrator credentials (HTTP Basic)")
@SecurityRequirement(name = "basicAuth")
@ApiResponse(responseCode = "400", description = "Invalid request", content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
@ApiResponse(responseCode = "401", description = "Missing or invalid administrator credentials", content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
@ApiResponse(responseCode = "403", description = "Authenticated but not an administrator", content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
@ApiResponse(responseCode = "500", description = "Internal error", content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
@ApiResponse(responseCode = "503", description = "Registry data store unavailable or timed out", content = @Content(mediaType = "application/problem+json", schema = @Schema(implementation = ProblemDetail.class)))
public class AdminController {
    private final RegistryAdminService service;

    public AdminController(RegistryAdminService service) { this.service = service; }

    @PostMapping("/issuers")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Register an issuer with an optional validity window")
    @ApiResponse(responseCode = "201", description = "Issuer registered")
    @ApiResponse(responseCode = "409", description = "Issuer already registered")
    public IssuerResponse registerIssuer(@Valid @RequestBody IssuerRequest request) {
        return service.registerIssuer(request);
    }

    @GetMapping("/issuers")
    public List<IssuerResponse> listIssuers(@RequestParam(required = false) IssuerStatus status,
                                            @RequestParam(defaultValue = "0") int page,
                                            @RequestParam(defaultValue = "50") int size) {
        return service.listIssuers(status, page, size);
    }

    @GetMapping("/issuers/{issuerId}")
    public IssuerResponse getIssuer(@PathVariable String issuerId) { return service.getIssuer(issuerId); }

    @PatchMapping("/issuers/{issuerId}/status")
    public IssuerResponse setIssuerStatus(@PathVariable String issuerId, @Valid @RequestBody IssuerStatusRequest request) {
        return service.setIssuerStatus(issuerId, request.status());
    }

    @PostMapping("/issuers/{issuerId}/authorizations")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Authorise an issuer for a credential type with an optional validity window")
    @ApiResponse(responseCode = "201", description = "Authorisation created")
    @ApiResponse(responseCode = "409", description = "Authorisation already exists")
    public AuthorizationResponse authorize(@PathVariable String issuerId, @Valid @RequestBody AuthorizationRequest request) {
        return service.authorize(issuerId, request);
    }

    @GetMapping("/issuers/{issuerId}/authorizations")
    public List<AuthorizationResponse> listForIssuer(@PathVariable String issuerId) { return service.listForIssuer(issuerId); }

    @GetMapping("/authorizations")
    public List<AuthorizationResponse> listAuthorizations(@RequestParam(required = false) String issuerId,
                                                          @RequestParam(required = false) String credentialType,
                                                          @RequestParam(required = false) AuthorizationStatus status,
                                                          @RequestParam(defaultValue = "0") int page,
                                                          @RequestParam(defaultValue = "50") int size) {
        return service.listAuthorizations(issuerId, credentialType, status, page, size);
    }

    @PostMapping("/issuers/{issuerId}/authorizations/{credentialType}/revoke")
    public AuthorizationResponse revoke(@PathVariable String issuerId, @PathVariable String credentialType) {
        return service.setAuthorizationStatus(issuerId, credentialType, AuthorizationStatus.REVOKED);
    }

    @PostMapping("/issuers/{issuerId}/authorizations/{credentialType}/reactivate")
    public AuthorizationResponse reactivate(@PathVariable String issuerId, @PathVariable String credentialType) {
        return service.setAuthorizationStatus(issuerId, credentialType, AuthorizationStatus.ACTIVE);
    }
}
