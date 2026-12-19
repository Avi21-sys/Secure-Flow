package com.secureflow.secureflow_backend.common.util;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;

public final class MttrCalculator {

    private MttrCalculator() {
    }

    /**
     * Calculates the Mean Time To Resolve (MTTR) in hours from a list of [createdAt, resolvedAt] timestamp pairs.
     *
     * Rules:
     * - Only pairs where both createdAt and resolvedAt are non-null and resolvedAt >= createdAt are included.
     * - Durations preserve fractional seconds (via Duration.toNanos() / 1_000_000_000.0).
     * - Returns 0.0 if there are no qualifying records.
     * - Averages unrounded durations and rounds the final result to 2 decimal places for clean presentation.
     */
    public static double calculateMttrHours(List<Object[]> timestampPairs) {
        if (timestampPairs == null || timestampPairs.isEmpty()) {
            return 0.0;
        }

        double totalSeconds = 0.0;
        long validCount = 0;

        for (Object[] pair : timestampPairs) {
            if (pair == null || pair.length < 2) {
                continue;
            }

            Object createdObj = pair[0];
            Object resolvedObj = pair[1];

            if (!(createdObj instanceof LocalDateTime createdAt) || !(resolvedObj instanceof LocalDateTime resolvedAt)) {
                continue;
            }

            if (resolvedAt.isBefore(createdAt)) {
                continue;
            }

            Duration duration = Duration.between(createdAt, resolvedAt);
            double seconds = duration.toNanos() / 1_000_000_000.0;
            totalSeconds += seconds;
            validCount++;
        }

        if (validCount == 0) {
            return 0.0;
        }

        double averageSeconds = totalSeconds / validCount;
        double hours = averageSeconds / 3600.0;

        // Round to 2 decimal places for presentation
        return BigDecimal.valueOf(hours)
                .setScale(2, RoundingMode.HALF_UP)
                .doubleValue();
    }
}
