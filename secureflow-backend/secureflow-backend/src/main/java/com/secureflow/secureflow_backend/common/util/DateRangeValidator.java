package com.secureflow.secureflow_backend.common.util;

import com.secureflow.secureflow_backend.common.exception.InvalidRequestException;

import java.time.LocalDate;

public final class DateRangeValidator {

    private DateRangeValidator() {
    }

    /**
     * Validates that startDate and endDate are supplied together,
     * and that startDate is not after endDate.
     */
    public static void validate(LocalDate startDate, LocalDate endDate) {
        boolean hasStart = startDate != null;
        boolean hasEnd = endDate != null;

        if (hasStart != hasEnd) {
            throw new InvalidRequestException("Both startDate and endDate must be provided together, or neither");
        }

        if (hasStart && hasEnd && startDate.isAfter(endDate)) {
            throw new InvalidRequestException("startDate must not be after endDate");
        }
    }
}
