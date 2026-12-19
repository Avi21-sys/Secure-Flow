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
        List<Period> periods = generatePeriods(startDate, endDate, granularity);
        Map<LocalDate, Long> counts = countTimestampsByPeriod(timestamps, startDate, endDate, granularity);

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

    /**
     * Mapper used by the generic {@link #calculateTrend(List, LocalDate, LocalDate, Granularity, TrendPointMapper)}
     * overload to build a caller-supplied trend point type from a period and its count.
     *
     * @param <T> the trend point type produced by the mapper
     */
    @FunctionalInterface
    public interface TrendPointMapper<T> {
        T map(LocalDate periodStart, LocalDate periodEnd, long count);
    }

    /**
     * Generic overload of {@link #calculateTrend(List, LocalDate, LocalDate, Granularity)} that lets callers
     * produce trend points of any type (for example {@link IncidentTrendResponse.TrendDataPoint}) while reusing
     * the same period generation, zero-count filling, and range-filtering logic.
     *
     * <p>This is backward compatible: the existing {@code VulnerabilityTrendResponse} overload is unchanged.
     *
     * @param timestamps  the event timestamps to bucket
     * @param startDate   inclusive range start
     * @param endDate     inclusive range end
     * @param granularity DAILY, WEEKLY or MONTHLY
     * @param mapper      maps each period (start, end, count) to a trend point of type T
     * @param <T>         the trend point type
     * @return one trend point per period in the range, including zero-count periods
     */
    public static <T> List<T> calculateTrend(
            List<LocalDateTime> timestamps,
            LocalDate startDate,
            LocalDate endDate,
            Granularity granularity,
            TrendPointMapper<T> mapper
    ) {
        List<Period> periods = generatePeriods(startDate, endDate, granularity);
        Map<LocalDate, Long> counts = countTimestampsByPeriod(timestamps, startDate, endDate, granularity);

        List<T> result = new ArrayList<>();
        for (Period period : periods) {
            long count = counts.getOrDefault(period.start, 0L);
            result.add(mapper.map(period.start, period.end, count));
        }

        return result;
    }

    /**
     * Counts timestamps that fall within {@code [startDate, endDate]}, bucketed by their period start
     * date for the given granularity.
     */
    private static Map<LocalDate, Long> countTimestampsByPeriod(
            List<LocalDateTime> timestamps,
            LocalDate startDate,
            LocalDate endDate,
            Granularity granularity
    ) {
        return timestamps.stream()
                .map(LocalDateTime::toLocalDate)
                .filter(d -> !d.isBefore(startDate) && !d.isAfter(endDate))
                .collect(Collectors.groupingBy(
                        d -> getPeriodStart(d, granularity),
                        Collectors.counting()
                ));
    }

    private record Period(LocalDate start, LocalDate end) {}
}
