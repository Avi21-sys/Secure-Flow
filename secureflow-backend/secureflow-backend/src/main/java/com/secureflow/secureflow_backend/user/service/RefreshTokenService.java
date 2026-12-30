package com.secureflow.secureflow_backend.user.service;

import com.secureflow.secureflow_backend.common.exception.InvalidRefreshTokenException;
import com.secureflow.secureflow_backend.common.exception.RefreshTokenReuseException;
import com.secureflow.secureflow_backend.user.entity.RefreshToken;
import com.secureflow.secureflow_backend.user.repository.RefreshTokenRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HexFormat;

@Service
@RequiredArgsConstructor
public class RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;

    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${jwt.refresh-expiration}")
    private long refreshExpiration;

    // Generates a cryptographically secure random refresh token.
    public String generateRefreshToken() {

        byte[] randomBytes = new byte[32];

        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
    }

    // Converts the raw refresh token into a SHA-256 hash.
    public String hashToken(String rawToken) {

        try {
            MessageDigest messageDigest =
                    MessageDigest.getInstance("SHA-256");

            byte[] hashBytes = messageDigest.digest(
                    rawToken.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(hashBytes);

        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                    "SHA-256 algorithm is not available",
                    exception
            );
        }
    }

    // Validates and rotates an existing refresh token.
    @Transactional(noRollbackFor = RefreshTokenReuseException.class)
    public RefreshTokenRotationResult rotateRefreshToken(String rawToken) {

        // 1. Hash the presented refresh token.
        String tokenHash = hashToken(rawToken);

        // 2. Find and lock the existing database record.
        RefreshToken currentToken = refreshTokenRepository
                .findByTokenHashForUpdate(tokenHash)
                .orElseThrow(() ->
                        new InvalidRefreshTokenException(
                                "Invalid refresh token"
                        )
                );

        LocalDateTime now = LocalDateTime.now();

        // 3. Check whether the token was already revoked.
        if (currentToken.getRevokedAt() != null) {

            // A replacement ID means this token was previously rotated.
            if (currentToken.getReplacedByTokenId() != null) {

                revokeTokenFamily(currentToken.getTokenFamily(), now);

                throw new RefreshTokenReuseException(
                        "Refresh token reuse detected"
                );
            }

            throw new InvalidRefreshTokenException(
                    "Refresh token has been revoked"
            );
        }

        // 4. Check individual token expiration.
        if (!now.isBefore(currentToken.getExpiresAt())) {
            throw new InvalidRefreshTokenException(
                    "Refresh token has expired"
            );
        }

        // 5. Check maximum session expiration.
        if (!now.isBefore(currentToken.getSessionExpiresAt())) {
            throw new InvalidRefreshTokenException(
                    "Session has expired"
            );
        }

        // 6. Generate a replacement refresh token.
        String newRawToken = generateRefreshToken();

        String newTokenHash = hashToken(newRawToken);

        // 7. Calculate replacement expiration.
        LocalDateTime newExpiry = now.plus(
                Duration.ofMillis(refreshExpiration)
        );

        // Never allow the token to outlive its original session.
        if (newExpiry.isAfter(currentToken.getSessionExpiresAt())) {
            newExpiry = currentToken.getSessionExpiresAt();
        }

        // 8. Create replacement database record.
        RefreshToken replacementToken = RefreshToken.builder()
                .user(currentToken.getUser())
                .tokenHash(newTokenHash)
                .tokenFamily(currentToken.getTokenFamily())
                .issuedAt(now)
                .expiresAt(newExpiry)
                .sessionExpiresAt(currentToken.getSessionExpiresAt())
                .build();

        // Save first so that the replacement receives its database ID.
        replacementToken = refreshTokenRepository.saveAndFlush(
                replacementToken
        );

        // 9. Revoke the old token and link its replacement.
        currentToken.setRevokedAt(now);

        currentToken.setReplacedByTokenId(
                replacementToken.getId()
        );

        refreshTokenRepository.save(currentToken);

        // 10. Return the user and new raw refresh token, including the new token's expiry.
        return new RefreshTokenRotationResult(
                currentToken.getUser().getEmail(),
                newRawToken,
                newExpiry
        );
    }

    // Revokes every token belonging to the affected login session.
    private void revokeTokenFamily(
            String tokenFamily,
            LocalDateTime now
    ) {

        refreshTokenRepository.findAllByTokenFamily(tokenFamily)
                .forEach(token -> {

                    if (token.getRevokedAt() == null) {
                        token.setRevokedAt(now);
                    }
                });

        // Persist the family revocation.
        refreshTokenRepository.flush();
    }

    // Revokes the login session associated with a presented refresh token.
    @Transactional
    public void revokeByRawToken(String rawToken) {

        if (rawToken == null || rawToken.isBlank()) {
            return;
        }

        // Hash the raw token before searching the database.
        String tokenHash = hashToken(rawToken);

        // Find and lock the matching token record.
        RefreshToken token = refreshTokenRepository
                .findByTokenHashForUpdate(tokenHash)
                .orElse(null);

        // Unknown tokens require no database changes.
        if (token == null) {
            return;
        }

        // Revoke all tokens belonging to this login session.
        revokeTokenFamily(token.getTokenFamily(), LocalDateTime.now());
    }
}