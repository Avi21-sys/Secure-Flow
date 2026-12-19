package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentTrendResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;

import java.time.LocalDate;

public interface DashboardService {

    DashboardResponse getDashboard();

    DashboardResponse getDashboard(LocalDate startDate, LocalDate endDate);

    VulnerabilityTrendResponse getVulnerabilityTrends(LocalDate startDate, LocalDate endDate);

    IncidentTrendResponse getIncidentTrends(LocalDate startDate, LocalDate endDate);

    // Organization-level dashboard methods
    DashboardResponse getOrganizationDashboard(Long organizationId, LocalDate startDate, LocalDate endDate);

    VulnerabilityTrendResponse getOrganizationVulnerabilityTrends(Long organizationId, LocalDate startDate, LocalDate endDate);

    IncidentTrendResponse getOrganizationIncidentTrends(Long organizationId, LocalDate startDate, LocalDate endDate);
}
