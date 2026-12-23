package com.secureflow.secureflow_backend.dashboard.dto;

import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import java.time.LocalDateTime;
import jakarta.persistence.*;

/**
 * DTO for incident aging projection query.
 * Used with @Query NEW constructor syntax.
 */
public class IncidentAgingProjectionDto {

    private LocalDateTime createdAt;

    private IncidentSeverity severity;

    public IncidentAgingProjectionDto() {
    }

    public IncidentAgingProjectionDto(LocalDateTime createdAt, IncidentSeverity severity) {
        this.createdAt = createdAt;
        this.severity = severity;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public IncidentSeverity getSeverity() {
        return severity;
    }

    public void setSeverity(IncidentSeverity severity) {
        this.severity = severity;
    }
}