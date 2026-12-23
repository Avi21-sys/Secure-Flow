package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.common.response.ApiResponse;
import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentTrendResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityAgingResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;

import java.time.LocalDate;
import java.util.List;

public interface DashboardService {

    DashboardResponse getDashboard();

    DashboardResponse getDashboard(LocalDate startDate, LocalDate endDate);

    VulnerabilityTrendResponse getVulnerabilityTrends(LocalDate startDate, LocalDate endDate);

    IncidentTrendResponse getIncidentTrends(LocalDate startDate, LocalDate endDate);

    // Organization-level dashboard methods
    DashboardResponse getOrganizationDashboard(Long organizationId, LocalDate startDate, LocalDate endDate);

    VulnerabilityTrendResponse getOrganizationVulnerabilityTrends(Long organizationId, LocalDate startDate, LocalDate endDate);

    IncidentTrendResponse getOrganizationIncidentTrends(Long organizationId, LocalDate startDate, LocalDate endDate);

    // Vulnerability aging methods
    VulnerabilityAgingResponse getVulnerabilityAging(LocalDate startDate, LocalDate endDate);

    VulnerabilityAgingResponse getOrganizationVulnerabilityAging(Long organizationId, LocalDate startDate, LocalDate endDate);

    // Incident aging methods
    IncidentAgingResponse getIncidentAging(LocalDate startDate, LocalDate endDate);

    IncidentAgingResponse getOrganizationIncidentAging(Long organizationId, LocalDate startDate, LocalDate endDate);
}