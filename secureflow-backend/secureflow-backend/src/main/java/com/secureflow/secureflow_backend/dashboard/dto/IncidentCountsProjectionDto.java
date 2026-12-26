package com.secureflow.secureflow_backend.dashboard.dto;

import lombok.*;

/**
 * DTO for combined incident counts projection using conditional aggregation.
 * Replaces three separate count queries (total, open, resolved) with one JPQL query.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IncidentCountsProjectionDto {

    private long totalIncidents;

    private long openIncidents;

    private long resolvedIncidents;
}