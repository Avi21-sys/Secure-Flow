package com.secureflow.secureflow_backend.common.util;

import com.secureflow.secureflow_backend.common.exception.InvalidRequestException;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class DateRangeValidatorTest {

    @Test
    void validate_bothDatesNull_doesNotThrow() {
        assertDoesNotThrow(() -> DateRangeValidator.validate(null, null));
    }

    @Test
    void validate_validRange_doesNotThrow() {
        assertDoesNotThrow(() -> DateRangeValidator.validate(
                LocalDate.of(2026, 1, 1), LocalDate.of(2026, 1, 31)
        ));
    }

    @Test
    void validate_startEqualEnd_doesNotThrow() {
        assertDoesNotThrow(() -> DateRangeValidator.validate(
                LocalDate.of(2026, 3, 16), LocalDate.of(2026, 3, 16)
        ));
    }

    @Test
    void validate_onlyStartDate_throws() {
        InvalidRequestException ex = assertThrows(
                InvalidRequestException.class,
                () -> DateRangeValidator.validate(LocalDate.of(2026, 1, 1), null)
        );
        assertEquals("Both startDate and endDate must be provided together, or neither", ex.getMessage());
    }

    @Test
    void validate_onlyEndDate_throws() {
        InvalidRequestException ex = assertThrows(
                InvalidRequestException.class,
                () -> DateRangeValidator.validate(null, LocalDate.of(2026, 1, 31))
        );
        assertEquals("Both startDate and endDate must be provided together, or neither", ex.getMessage());
    }

    @Test
    void validate_startDateAfterEndDate_throws() {
        InvalidRequestException ex = assertThrows(
                InvalidRequestException.class,
                () -> DateRangeValidator.validate(LocalDate.of(2026, 2, 1), LocalDate.of(2026, 1, 1))
        );
        assertEquals("startDate must not be after endDate", ex.getMessage());
    }
}
