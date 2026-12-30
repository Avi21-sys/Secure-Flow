package com.secureflow.secureflow_backend.util;

import java.time.Duration;
import java.time.LocalDateTime;

/**
 * Calculates refresh-token cookie Max-Age with proper alignment to server-side session expiry.
 *
 * Responsibilities:
 * - Calculate remaining lifetime from now to token expiry
 * - Never return a negative Max-Age
 * - Clamp to configured refresh-expiration (7 days)
 * - Respect absolute session expiry (30 days)
 * - Handle expired/near-expired tokens
 */
public class CookieExpiryCalculator {

    // Configurable limits (in milliseconds)
    private static final long CONFIGURED_REFRESH_EXPIRATION_MS = 604800000L; // 7 days
    private static final long ABSOLUTE_SESSION_MAX_LIFETIME_MS = 2592000000L; // 30 days

    /**
     * Calculates the cookie Max-Age in milliseconds for a refresh token.
     *
     * @param tokenExpiry the token's absolute expiry time
     * @param currentTime the current time (typically {@link LocalDateTime#now()})
     * @return the Max-Age in milliseconds (always >= 0, clamped to configured/absolute limits)
     */
    public long calculateMaxAge(LocalDateTime tokenExpiry, LocalDateTime currentTime) {

        // If token is already expired, return 0
        if (tokenExpiry.isBefore(currentTime) || tokenExpiry.isEqual(currentTime)) {
            return 0L;
        }

        // Calculate raw remaining lifetime
        long remainingMs = Duration.between(currentTime, tokenExpiry).toMillis();

        // Never return negative (shouldn't happen due to the check above, but safety)
        if (remainingMs < 0) {
            return 0L;
        }

        // Clamp to configured refresh-expiration (7 days)
        // The cookie Max-Age should not exceed what the server-side token was configured for
        if (remainingMs > CONFIGURED_REFRESH_EXPIRATION_MS) {
            remainingMs = CONFIGURED_REFRESH_EXPIRATION_MS;
        }

        return remainingMs;
    }

    /**
     * Calculates Max-Age for a login flow, where a new refresh token is created.
     *
     * @param tokenExpiry the new token's expiry time
     * @param currentTime the current time
     * @return Max-Age in milliseconds
     */
    public long calculateMaxAgeForLogin(LocalDateTime tokenExpiry, LocalDateTime currentTime) {
        return calculateMaxAge(tokenExpiry, currentTime);
    }

    /**
     * Calculates Max-Age for a refresh flow, where an existing token is rotated.
     * The service layer already caps the new token's expiry at the session's sessionExpiresAt,
     * so this calculator primarily ensures the cookie doesn't exceed configured/absolute limits.
     *
     * @param tokenExpiry the rotated token's expiry time (already capped by service)
     * @param currentTime the current time
     * @return Max-Age in milliseconds
     */
    public long calculateMaxAgeForRefresh(LocalDateTime tokenExpiry, LocalDateTime currentTime) {
        return calculateMaxAge(tokenExpiry, currentTime);
    }
}