package io.cdpi.trustregistry.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(schema = "trust", name = "issuer")
public class Issuer {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(name = "did", nullable = false, unique = true, length = 512)
    private String did;
    @Column(name = "display_name", nullable = false, length = 255)
    private String displayName;
    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private IssuerStatus status = IssuerStatus.ACTIVE;
    @Column(name = "valid_from")
    private Instant validFrom;
    @Column(name = "valid_until")
    private Instant validUntil;
    @Column(name = "created_at", nullable = false, insertable = false, updatable = false)
    private Instant createdAt;
    @Column(name = "updated_at", nullable = false, insertable = false, updatable = false)
    private Instant updatedAt;

    protected Issuer() { }

    public Issuer(String did, String displayName) {
        this.did = did;
        this.displayName = displayName;
    }

    public Long getId() { return id; }
    public String getDid() { return did; }
    public String getDisplayName() { return displayName; }
    public IssuerStatus getStatus() { return status; }
    public void setStatus(IssuerStatus status) { this.status = status; }
    public Instant getValidFrom() { return validFrom; }
    public Instant getValidUntil() { return validUntil; }
    public void setValidity(Instant validFrom, Instant validUntil) {
        if (validFrom != null && validUntil != null && !validFrom.isBefore(validUntil)) {
            throw new IllegalArgumentException("validFrom must be before validUntil");
        }
        this.validFrom = validFrom;
        this.validUntil = validUntil;
    }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}