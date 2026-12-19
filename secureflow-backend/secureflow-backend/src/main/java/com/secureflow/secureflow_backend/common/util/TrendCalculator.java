package com.secureflow.secureflow_backend.common.util;

import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public final class TrendCalculator {

    private TrendCalculator() {
    }

    public enum Granularity {
        DAILY,
        WEEKLY,
        MONTHLY
    }

    /**
     * Determines the appropriate granularity based on the date range.
     * - Up to 31 days: DAILY
     * - Up to 12 months: WEEKLY
     * - More than 12 months: MONTHLY
     */
    public static Granularity determineGranularity(LocalDate startDate, LocalDate endDate) {
        long days = ChronoUnit.DAYS.between(startDate, endDate) + 1; // inclusive
        if (days <= 31) {
            return Granularity.DAILY;
        } else if (days <= 366) {
            return Granularity.WEEKLY;
        } else {
            return Granularity.MONTHLY;
        }
    }

    /**
     * Calculates the period start for a given date and granularity.
     */
    public static LocalDate getPeriodStart(LocalDate date, Granularity granularity) {
        return switch (granularity) {
            case DAILY -> date;
            case WEEKLY -> date.minusDays(date.getDayOfWeek().getValue() - 1); // Monday as start of week
            case MONTHLY -> date.withDayOfMonth(1);
        };
    }

    /**
     * Calculates the period end for a given date and granularity.
     */
    public static LocalDate getPeriodEnd(LocalDate date, Granularity granularity) {
        return switch (granularity) {
            case DAILY -> date;
            case WEEKLY -> date.plusDays(7 - date.getDayOfWeek().getValue()); // Sunday as end of week
            case MONTHLY -> date.withDayOfMonth(date.lengthOfMonth());
        };
    }

    /**
     * Generates a list of all periods between startDate and endDate (inclusive) for the given granularity.
     */
    public static List<Period> generatePeriods(LocalDate startDate, LocalDate endDate, Granularity granularity) {
        List<Period> periods = new ArrayList<>();
        LocalDate current = getPeriodStart(startDate, granularity);

        while (!current.isAfter(endDate)) {
            LocalDate periodEnd = getPeriodEnd(current, granularity);
            if (periodEnd.isAfter(endDate)) {
                periodEnd = endDate;
            }
            periods.add(new Period(current, periodEnd));
            current = getNextPeriodStart(current, granularity);
        }

        return periods;
    }

    private static LocalDate getNextPeriodStart(LocalDate current, Granularity granularity) {
        return switch (granularity) {
            case DAILY -> current.plusDays(1);
            case WEEKLY -> current.plusWeeks(1);
            case MONTHLY -> current.plusMonths(1);
        };
    }

    /**
     * Groups timestamps by period and returns counts for each period, including zero-count periods.
     */
    public static List<VulnerabilityTrendResponse.TrendDataPoint> calculateTrend(
            List<LocalDateTime> timestamps,
            LocalDate startDate,
            LocalDate endDate,
            Granularity granularity
    ) {
        // Generate all periods
        List<Period> periods = generatePeriods(startDate, endDate, granularity);

        // Count timestamps per period
        Map<LocalDate, Long> counts = timestamps.stream()
                .map(LocalDateTime::toLocalDate)
                .filter(d -> !d.isBefore(startDate) && !d.isAfter(endDate))
                .collect(Collectors.groupingBy(
                        d -> getPeriodStart(d, granularity),
                        Collectors.counting()
                ));

        // Build response with zero counts for missing periods
        List<VulnerabilityTrendResponse.TrendDataPoint> result = new ArrayList<>();
        for (Period period : periods) {
            long count = counts.getOrDefault(period.start, 0L);
            result.add(VulnerabilityTrendResponse.TrendDataPoint.builder()
                    .periodStart(period.start)
                    .periodEnd(period.end)
                    .count(count)
                    .build());
        }

        return result;
    }

    private record Period(LocalDate start, LocalDate end) {}
}
