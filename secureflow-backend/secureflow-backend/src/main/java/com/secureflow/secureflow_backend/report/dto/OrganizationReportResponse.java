package com.secureflow.secureflow_backend.report.dto;

import lombok.*;

import java.time.LocalDateTime;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class OrganizationReportResponse {

    private String reportType;

    private String organizationName;

    private long totalProjects;

    private long totalVulnerabilities;

    private long criticalVulnerabilities;

    private long highVulnerabilities;

    private long mediumVulnerabilities;

    private long lowVulnerabilities;

    private long totalIncidents;

    private long openIncidents;

    private long resolvedIncidents;

    private double riskScore;

    private double vulnerabilityMttrHours;

    private double incidentMttrHours;

    private LocalDateTime generatedAt;
}