package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;

import java.time.LocalDate;

public interface DashboardService {

    DashboardResponse getDashboard();

    DashboardResponse getDashboard(LocalDate startDate, LocalDate endDate);
}
