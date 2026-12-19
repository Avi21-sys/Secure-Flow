package com.secureflow.secureflow_backend.dashboard.controller;

import com.secureflow.secureflow_backend.common.response.ApiResponse;
import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentTrendResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;
import com.secureflow.secureflow_backend.dashboard.service.DashboardService;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;

@RestController
@RequestMapping("/api/v1/dashboard")
@RequiredArgsConstructor
public class DashboardController {

    private final DashboardService dashboardService;


    @GetMapping
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<DashboardResponse>> getDashboard(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        DashboardResponse dashboard = dashboardService.getDashboard(startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<DashboardResponse>builder()
                        .success(true)
                        .message("Dashboard data fetched successfully")
                        .data(dashboard)
                        .build()
        );
    }

    @GetMapping("/vulnerability-trends")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<VulnerabilityTrendResponse>> getVulnerabilityTrends(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        VulnerabilityTrendResponse trends = dashboardService.getVulnerabilityTrends(startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<VulnerabilityTrendResponse>builder()
                        .success(true)
                        .message("Vulnerability trends fetched successfully")
                        .data(trends)
                        .build()
        );
    }

    @GetMapping("/incident-trends")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<IncidentTrendResponse>> getIncidentTrends(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        IncidentTrendResponse trends = dashboardService.getIncidentTrends(startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<IncidentTrendResponse>builder()
                        .success(true)
                        .message("Incident trends fetched successfully")
                        .data(trends)
                        .build()
        );
    }
}