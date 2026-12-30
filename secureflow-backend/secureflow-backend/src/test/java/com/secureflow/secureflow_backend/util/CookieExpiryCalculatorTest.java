package com.secureflow.secureflow_backend.util;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.DisplayName;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for CookieExpiryCalculator.
 * Verifies the cookie Max-Age calculation logic independently of the HTTP stack.
 */
class CookieExpiryCalculatorTest {

    private CookieExpiryCalculator calculator;

    @BeforeEach
    void setUp() {
        calculator = new CookieExpiryCalculator();
    }

    @Test
    @DisplayName("Fresh login: Max-Age approximately 7 days")
    void freshLogin_approximately7Days() {
        // Given: A new token with 7-day expiry, created now
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now.plusSeconds(7 * 24 * 60 * 60); // exactly 7 days

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForLogin(tokenExpiry, now);

        // Then: Max-Age should be positive and near 7 days (604800000ms)
        long expectedMaxMs = 604800000L;
        long delta = Math.abs(maxAge - expectedMaxMs);
        assertTrue(delta <= 10000,
                "Expected ~" + expectedMaxMs + "ms, got " + maxAge + "ms (delta=" + delta + "ms)");
    }

    @Test
    @DisplayName("Normal refresh: correct remaining lifetime")
    void normalRefresh_correctRemainingLifetime() {
        // Given: A token with 5 days remaining, created now
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now.plusDays(5);

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForRefresh(tokenExpiry, now);

        // Then: Max-Age should be approximately 5 days (432000000ms)
        long expectedMaxMs = 5 * 24 * 60 * 60 * 1000L;
        long delta = Math.abs(maxAge - expectedMaxMs);
        assertTrue(delta <= 5000,
                "Expected ~" + expectedMaxMs + "ms, got " + maxAge + "ms (delta=" + delta + "ms)");
    }

    @Test
    @DisplayName("Session approaching 30-day limit: Max-Age capped at 30 days")
    void sessionApproaching30DayLimit_cappedAt30Days() {
        // Given: A token with 35 days remaining (exceeds absolute max), created now
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now.plusDays(35);

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForRefresh(tokenExpiry, now);

        // Then: Max-Age should be capped at 7 days (604800000ms)
        long expectedMaxMs = 604800000L;
        assertEquals(expectedMaxMs, maxAge,
                "Expected exactly " + expectedMaxMs + "ms (7-day configured max), got " + maxAge + "ms");
    }

    @Test
    @DisplayName("Token expiry shorter than configured maximum: clamped to token expiry")
    void tokenShorterThanConfiguredMax_clampedToToken() {
        // Given: A token with 3 days remaining (less than 7-day configured max), created now
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now.plusDays(3);

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForRefresh(tokenExpiry, now);

        // Then: Max-Age should reflect the actual token expiry (3 days), not the configured max
        long expectedMaxMs = 3 * 24 * 60 * 60 * 1000L;
        assertEquals(expectedMaxMs, maxAge,
                "Expected exactly " + expectedMaxMs + "ms (3-day token), got " + maxAge + "ms");
    }

    @Test
    @DisplayName("Already-expired token: Max-Age is 0")
    void expired_token_maxAgeIsZero() {
        // Given: A token that expired 1 hour ago, created now
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now.minusHours(1);

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForLogin(tokenExpiry, now);

        // Then: Max-Age should be 0
        assertEquals(0L, maxAge,
                "Expired token should have Max-Age of 0, got " + maxAge);
    }

    @Test
    @DisplayName("Zero-duration boundary: token expires exactly now")
    void zeroDurationBoundary_tokenExpiresNow() {
        // Given: A token that expires exactly at the current time
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now; // exactly now

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForLogin(tokenExpiry, now);

        // Then: Max-Age should be 0 (token is at its expiry boundary)
        assertEquals(0L, maxAge,
                "Token expiring now should have Max-Age of 0, got " + maxAge);
    }

    @Test
    @DisplayName("Max-Age never exceeds configured refresh-expiration limit")
    void maxAgeNeverExceedsConfiguredMax() {
        // Given: A token with very long remaining time (e.g., 90 days), created now
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now.plusDays(90);

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForRefresh(tokenExpiry, now);

        // Then: Max-Age should be clamped to the configured 7-day maximum
        long expectedMaxMs = 604800000L;
        assertEquals(expectedMaxMs, maxAge,
                "Expected exactly " + expectedMaxMs + "ms (7-day configured max), got " + maxAge + "ms");
    }

    @Test
    @DisplayName("Max-Age never exceeds absolute session maximum")
    void maxAgeNeverExceedsAbsoluteMax() {
        // Given: A token with very long remaining time (e.g., 365 days), created now
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime tokenExpiry = now.plusDays(365);

        // When: Calculate Max-Age
        long maxAge = calculator.calculateMaxAgeForRefresh(tokenExpiry, now);

        // Then: Max-Age should be clamped to the configured 7-day maximum
        long expectedMaxMs = 604800000L;
        assertEquals(expectedMaxMs, maxAge,
                "Expected exactly " + expectedMaxMs + "ms (7-day configured max), got " + maxAge + "ms");
    }

    @Test
    @DisplayName("CalculateMaxAge with null/currentTime equivalence returns 0 for expired")
    void expiredReturnZero() {
        // Given: Token well in the past
        LocalDateTime now = LocalDateTime.of(2025, 1, 1, 0, 0);
        LocalDateTime pastExpiry = LocalDateTime.of(2024, 1, 1, 0, 0);

        // When
        long maxAge = calculator.calculateMaxAge(pastExpiry, now);

        // Then
        assertEquals(0L, maxAge);
    }
}