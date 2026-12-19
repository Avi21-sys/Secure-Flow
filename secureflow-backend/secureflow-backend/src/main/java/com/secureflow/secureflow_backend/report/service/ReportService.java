package com.secureflow.secureflow_backend.report.service;

import com.secureflow.secureflow_backend.report.dto.ReportResponse;

import java.time.LocalDate;

public interface ReportService {

    ReportResponse generateSecurityReport(Long projectId);

    ReportResponse generateSecurityReport(Long projectId, LocalDate startDate, LocalDate endDate);
}
