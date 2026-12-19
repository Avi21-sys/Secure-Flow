package com.secureflow.secureflow_backend.common.util;

import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class TrendCalculatorTest {

    @Test
    void determineGranularity_upTo31Days_returnsDaily() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2026, 1, 31); // 31 days

        TrendCalculator.Granularity granularity = TrendCalculator.determineGranularity(start, end);

        assertEquals(TrendCalculator.Granularity.DAILY, granularity);
    }

    @Test
    void determineGranularity_32To366Days_returnsWeekly() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2026, 2, 1); // 32 days

        TrendCalculator.Granularity granularity = TrendCalculator.determineGranularity(start, end);

        assertEquals(TrendCalculator.Granularity.WEEKLY, granularity);

        // 6 months
        end = LocalDate.of(2026, 6, 30);
        granularity = TrendCalculator.determineGranularity(start, end);
        assertEquals(TrendCalculator.Granularity.WEEKLY, granularity);
    }

    @Test
    void determineGranularity_over366Days_returnsMonthly() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2027, 1, 2); // 367 days

        TrendCalculator.Granularity granularity = TrendCalculator.determineGranularity(start, end);

        assertEquals(TrendCalculator.Granularity.MONTHLY, granularity);
    }

    @Test
    void getPeriodStart_daily_returnsSameDate() {
        LocalDate date = LocalDate.of(2026, 1, 15);

        LocalDate periodStart = TrendCalculator.getPeriodStart(date, TrendCalculator.Granularity.DAILY);

        assertEquals(LocalDate.of(2026, 1, 15), periodStart);
    }

    @Test
    void getPeriodStart_weekly_returnsMonday() {
        // Wednesday Jan 14, 2026
        LocalDate date = LocalDate.of(2026, 1, 14);

        LocalDate periodStart = TrendCalculator.getPeriodStart(date, TrendCalculator.Granularity.WEEKLY);

        assertEquals(LocalDate.of(2026, 1, 12), periodStart); // Monday
    }

    @Test
    void getPeriodStart_monthly_returnsFirstDayOfMonth() {
        LocalDate date = LocalDate.of(2026, 1, 15);

        LocalDate periodStart = TrendCalculator.getPeriodStart(date, TrendCalculator.Granularity.MONTHLY);

        assertEquals(LocalDate.of(2026, 1, 1), periodStart);
    }

    @Test
    void getPeriodEnd_daily_returnsSameDate() {
        LocalDate date = LocalDate.of(2026, 1, 15);

        LocalDate periodEnd = TrendCalculator.getPeriodEnd(date, TrendCalculator.Granularity.DAILY);

        assertEquals(LocalDate.of(2026, 1, 15), periodEnd);
    }

    @Test
    void getPeriodEnd_weekly_returnsSunday() {
        // Wednesday Jan 14, 2026
        LocalDate date = LocalDate.of(2026, 1, 14);

        LocalDate periodEnd = TrendCalculator.getPeriodEnd(date, TrendCalculator.Granularity.WEEKLY);

        assertEquals(LocalDate.of(2026, 1, 18), periodEnd); // Sunday
    }

    @Test
    void getPeriodEnd_monthly_returnsLastDayOfMonth() {
        LocalDate date = LocalDate.of(2026, 1, 15);

        LocalDate periodEnd = TrendCalculator.getPeriodEnd(date, TrendCalculator.Granularity.MONTHLY);

        assertEquals(LocalDate.of(2026, 1, 31), periodEnd);
    }

    @Test
    void calculateTrend_daily_withTimestamps_groupsCorrectly() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2026, 1, 5); // 5 days

        List<LocalDateTime> timestamps = List.of(
                LocalDateTime.of(2026, 1, 1, 10, 0),
                LocalDateTime.of(2026, 1, 1, 14, 0), // Same day
                LocalDateTime.of(2026, 1, 3, 10, 0),
                LocalDateTime.of(2026, 1, 5, 10, 0)
        );

        List<VulnerabilityTrendResponse.TrendDataPoint> result = TrendCalculator.calculateTrend(
                timestamps, start, end, TrendCalculator.Granularity.DAILY
        );

        assertEquals(5, result.size()); // 5 days

        // Jan 1: 2 events
        assertEquals(2, result.get(0).getCount());
        assertEquals(LocalDate.of(2026, 1, 1), result.get(0).getPeriodStart());
        assertEquals(LocalDate.of(2026, 1, 1), result.get(0).getPeriodEnd());

        // Jan 2: 0 events
        assertEquals(0, result.get(1).getCount());

        // Jan 3: 1 event
        assertEquals(1, result.get(2).getCount());

        // Jan 4: 0 events
        assertEquals(0, result.get(3).getCount());

        // Jan 5: 1 event
        assertEquals(1, result.get(4).getCount());
    }

    @Test
    void calculateTrend_weekly_groupsByWeek() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2026, 1, 14); // 2 weeks

        List<LocalDateTime> timestamps = List.of(
                LocalDateTime.of(2026, 1, 1, 10, 0),  // Week 1 (Mon Dec 29 - Sun Jan 4)
                LocalDateTime.of(2026, 1, 5, 10, 0),  // Week 2 (Mon Jan 5 - Sun Jan 11)
                LocalDateTime.of(2026, 1, 12, 10, 0)  // Week 3 (Mon Jan 12 - Sun Jan 18)
        );

        List<VulnerabilityTrendResponse.TrendDataPoint> result = TrendCalculator.calculateTrend(
                timestamps, start, end, TrendCalculator.Granularity.WEEKLY
        );

        assertEquals(3, result.size()); // 3 weeks overlapping the range

        // Week 1: Mon Dec 29 - Sun Jan 4 (clamped to Jan 1 - Jan 4)
        assertEquals(1, result.get(0).getCount());
        assertEquals(LocalDate.of(2025, 12, 29), result.get(0).getPeriodStart());
        assertEquals(LocalDate.of(2026, 1, 4), result.get(0).getPeriodEnd());

        // Week 2: Mon Jan 5 - Sun Jan 11
        assertEquals(1, result.get(1).getCount());
        assertEquals(LocalDate.of(2026, 1, 5), result.get(1).getPeriodStart());

        // Week 3: Mon Jan 12 - Sun Jan 18 (clamped to Jan 12 - Jan 14)
        assertEquals(1, result.get(2).getCount());
    }

    @Test
    void calculateTrend_emptyTimestamps_returnsZeroCounts() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2026, 1, 3);

        List<VulnerabilityTrendResponse.TrendDataPoint> result = TrendCalculator.calculateTrend(
                List.of(), start, end, TrendCalculator.Granularity.DAILY
        );

        assertEquals(3, result.size());
        assertEquals(0, result.get(0).getCount());
        assertEquals(0, result.get(1).getCount());
        assertEquals(0, result.get(2).getCount());
    }

    @Test
    void calculateTrend_filtersTimestampsOutsideRange() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2026, 1, 5);

        List<LocalDateTime> timestamps = List.of(
                LocalDateTime.of(2025, 12, 31, 10, 0), // Before range
                LocalDateTime.of(2026, 1, 3, 10, 0),   // Inside range
                LocalDateTime.of(2026, 1, 6, 10, 0)    // After range
        );

        List<VulnerabilityTrendResponse.TrendDataPoint> result = TrendCalculator.calculateTrend(
                timestamps, start, end, TrendCalculator.Granularity.DAILY
        );

        assertEquals(5, result.size());
        // Only Jan 3 should have count = 1
        assertEquals(1, result.get(2).getCount()); // Jan 3 (0-indexed: 2)
        assertEquals(0, result.get(0).getCount());
        assertEquals(0, result.get(4).getCount());
    }

    @Test
    void calculateTrend_monthly_groupsByMonth() {
        LocalDate start = LocalDate.of(2026, 1, 1);
        LocalDate end = LocalDate.of(2026, 3, 31); // 3 months

        List<LocalDateTime> timestamps = List.of(
                LocalDateTime.of(2026, 1, 15, 10, 0),
                LocalDateTime.of(2026, 2, 10, 10, 0),
                LocalDateTime.of(2026, 3, 5, 10, 0)
        );

        List<VulnerabilityTrendResponse.TrendDataPoint> result = TrendCalculator.calculateTrend(
                timestamps, start, end, TrendCalculator.Granularity.MONTHLY
        );

        assertEquals(3, result.size()); // Jan, Feb, Mar

        assertEquals(1, result.get(0).getCount()); // Jan
        assertEquals(LocalDate.of(2026, 1, 1), result.get(0).getPeriodStart());
        assertEquals(LocalDate.of(2026, 1, 31), result.get(0).getPeriodEnd());

        assertEquals(1, result.get(1).getCount()); // Feb
        assertEquals(LocalDate.of(2026, 2, 1), result.get(1).getPeriodStart());

        assertEquals(1, result.get(2).getCount()); // Mar
        assertEquals(LocalDate.of(2026, 3, 1), result.get(2).getPeriodStart());
    }
}
