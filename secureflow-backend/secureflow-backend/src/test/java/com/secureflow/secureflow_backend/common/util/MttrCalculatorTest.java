package com.secureflow.secureflow_backend.common.util;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class MttrCalculatorTest {

    @Test
    void calculateMttrHours_withValidPairs_returnsAverageHours() {
        // Two incidents: 1 hour and 3 hours = average 2 hours
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base.plusHours(1)});      // 1 hour
        pairs.add(new Object[]{base, base.plusHours(3)});       // 3 hours

        double result = MttrCalculator.calculateMttrHours(pairs);

        assertEquals(2.0, result);
    }

    @Test
    void calculateMttrHours_withFractionalSeconds_preservesPrecision() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);
        // 1 hour + 1.5 seconds = 3601.5 seconds = 1.00041666... hours
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base.plusHours(1).plusSeconds(1).plusNanos(500_000_000)});  // 1 hour 1.5 seconds

        double result = MttrCalculator.calculateMttrHours(pairs);

        // Should preserve fractional seconds and round to 2 decimal places
        assertEquals(1.00, result);
    }

    @Test
    void calculateMttrHours_withFractionalSecondsMultipleRecords_averagesUnrounded() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);
        // Record 1: 1 hour = 3600 seconds
        // Record 2: 2 hours = 7200 seconds
        // Average = 5400 seconds = 1.5 hours
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base.plusHours(1)});
        pairs.add(new Object[]{base, base.plusHours(2)});

        double result = MttrCalculator.calculateMttrHours(pairs);

        assertEquals(1.5, result);
    }

    @Test
    void calculateMttrHours_withZeroQualifyingRecords_returnsZero() {
        List<Object[]> pairs = new ArrayList<>();

        double result = MttrCalculator.calculateMttrHours(pairs);

        assertEquals(0.0, result);
    }

    @Test
    void calculateMttrHours_withNullList_returnsZero() {
        double result = MttrCalculator.calculateMttrHours(null);

        assertEquals(0.0, result);
    }

    @Test
    void calculateMttrHours_withNullTimestamps_skipsInvalidPairs() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base.plusHours(1)});      // valid
        pairs.add(new Object[]{null, base.plusHours(2)});      // invalid - null createdAt
        pairs.add(new Object[]{base, null});                   // invalid - null resolvedAt
        pairs.add(new Object[]{base.plusHours(3), base});       // invalid - resolvedAt before createdAt

        double result = MttrCalculator.calculateMttrHours(pairs);

        // Only first pair is valid: 1 hour
        assertEquals(1.0, result);
    }

    @Test
    void calculateMttrHours_withResolvedAtEqualsCreatedAt_zeroDuration() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base});  // 0 duration

        double result = MttrCalculator.calculateMttrHours(pairs);

        assertEquals(0.0, result);
    }

    @Test
    void calculateMttrHours_withMixedValidAndInvalid_onlyAveragesValid() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base.plusHours(2)});      // valid: 2 hours
        pairs.add(new Object[]{base, base.plusHours(4)});      // valid: 4 hours
        pairs.add(new Object[]{null, base.plusHours(1)});      // invalid
        pairs.add(new Object[]{base.plusHours(5), base});       // invalid - resolved before created

        double result = MttrCalculator.calculateMttrHours(pairs);

        // Average of 2 and 4 hours = 3 hours
        assertEquals(3.0, result);
    }

    @Test
    void calculateMttrHours_roundsToTwoDecimalPlaces() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);
        // 1 hour 1 second = 3601 seconds = 1.000277... hours -> rounds to 1.00
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base.plusHours(1).plusSeconds(1)});

        double result = MttrCalculator.calculateMttrHours(pairs);

        assertEquals(1.00, result);
    }

    @Test
    void calculateMttrHours_subSecondPrecision() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);
        // 500 milliseconds = 0.5 seconds = 0.00013888... hours
        List<Object[]> pairs = new ArrayList<>();
        pairs.add(new Object[]{base, base.plusNanos(500_000_000)});

        double result = MttrCalculator.calculateMttrHours(pairs);

        // Should round to 0.00 since it's less than 0.005 hours
        assertEquals(0.00, result);
    }
}
