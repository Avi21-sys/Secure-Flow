package com.secureflow.secureflow_backend.report.service;

import com.secureflow.secureflow_backend.report.dto.OrganizationReportResponse;
import com.secureflow.secureflow_backend.report.dto.ReportResponse;

import java.time.LocalDate;
import java.util.List;

public interface ReportService {

    ReportResponse generateSecurityReport(Long projectId);

    ReportResponse generateSecurityReport(Long projectId, LocalDate startDate, LocalDate endDate);

    OrganizationReportResponse generateOrganizationReport(Long organizationId, LocalDate startDate, LocalDate endDate);
}
