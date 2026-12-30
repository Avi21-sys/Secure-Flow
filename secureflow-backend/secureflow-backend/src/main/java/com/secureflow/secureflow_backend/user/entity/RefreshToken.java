package com.secureflow.secureflow_backend.user.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

@Entity
@Table(name = "refresh_tokens",
        indexes = {
            @Index(name = "idx_refresh_token_user", columnList = "user_id"),
            @Index(name = "idx_refresh_token_family", columnList = "token_family"),
            @Index(name = "idx_refresh_token_expiry", columnList = "expires_at")
        })
@Getter
@Setter
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // Multiple refresh tokens can belong to one user.
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    // SHA-256 hash of the raw refresh token.
    @Column(name = "token_hash", nullable = false, unique = true, length = 64)
    private String tokenHash;

    // Identifies the login session/device token family.
    @Column(name = "token_family", nullable = false, length = 36)
    private String tokenFamily;

    @Column(name = "issued_at", nullable = false)
    private LocalDateTime issuedAt;

    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    // Maximum expiry of the original login session (30 days).
    @Column(name = "session_expires_at", nullable = false)
    private LocalDateTime sessionExpiresAt;

    // Null means the token has not been revoked.
    @Column(name = "revoked_at")
    private LocalDateTime revokedAt;

    // ID of the token that replaced this token during rotation.
    @Column(name = "replaced_by_token_id")
    private Long replacedByTokenId;

    @PrePersist
    public void onCreate() {
        if (issuedAt == null) {
            issuedAt = LocalDateTime.now();
        }
    }
}
