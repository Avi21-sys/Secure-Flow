package com.secureflow.secureflow_backend.dashboard.dto;

import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import java.time.LocalDateTime;
import jakarta.persistence.*;

/**
 * Projection interface for incident aging data.
 * Maps to Incident.createdAt and Incident.severity.
 * Used by IncidentRepository.findUnresolvedSeverityByProjectIdsInAndDateRange().
 */
public interface IncidentAgingProjection {

    LocalDateTime createdAt();

    IncidentSeverity severity();
}