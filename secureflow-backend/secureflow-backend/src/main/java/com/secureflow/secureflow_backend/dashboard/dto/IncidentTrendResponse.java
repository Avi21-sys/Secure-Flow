package com.secureflow.secureflow_backend.dashboard.dto;

import lombok.*;

import java.time.LocalDate;
import java.util.List;

/**
 * Response for the incident trends endpoint.
 *
 * <p>Implementation note: the {@link com.secureflow.secureflow_backend.incident.entity.Incident}
 * entity has no associated status-history table. A resolved trend point is derived from the
 * incident's current stored {@code resolvedAt} column only. Consequently, the resolved trend
 * represents the <b>latest stored resolvedAt timestamp per incident</b>, not every historical
 * resolution event. If an incident is resolved, reopened (status moved away from RESOLVED, with
 * {@code resolvedAt} retained), and resolved again, only the most recent {@code resolvedAt} is
 * represented; earlier resolution events are not recoverable.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IncidentTrendResponse {

    private List<TrendDataPoint> opened;
    private List<TrendDataPoint> resolved;
    private LocalDate startDate;
    private LocalDate endDate;
    private String granularity; // "DAILY", "WEEKLY", "MONTHLY"

    @Getter
    @Setter
    @NoArgsConstructor
    @AllArgsConstructor
    @Builder
    public static class TrendDataPoint {
        private LocalDate periodStart;
        private LocalDate periodEnd;
        private long count;
    }
}
