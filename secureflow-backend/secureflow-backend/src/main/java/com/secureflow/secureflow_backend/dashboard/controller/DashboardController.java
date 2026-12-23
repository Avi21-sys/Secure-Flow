package com.secureflow.secureflow_backend.dashboard.controller;

import com.secureflow.secureflow_backend.common.response.ApiResponse;
import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentTrendResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityAgingResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;
import com.secureflow.secureflow_backend.dashboard.service.DashboardService;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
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

    // Organization-level dashboard endpoints

    @GetMapping("/organization/{organizationId}")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<DashboardResponse>> getOrganizationDashboard(
            @PathVariable Long organizationId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        DashboardResponse dashboard = dashboardService.getOrganizationDashboard(organizationId, startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<DashboardResponse>builder()
                        .success(true)
                        .message("Organization dashboard data fetched successfully")
                        .data(dashboard)
                        .build()
        );
    }

    @GetMapping("/organization/{organizationId}/vulnerability-trends")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<VulnerabilityTrendResponse>> getOrganizationVulnerabilityTrends(
            @PathVariable Long organizationId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        VulnerabilityTrendResponse trends = dashboardService.getOrganizationVulnerabilityTrends(organizationId, startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<VulnerabilityTrendResponse>builder()
                        .success(true)
                        .message("Organization vulnerability trends fetched successfully")
                        .data(trends)
                        .build()
        );
    }

    @GetMapping("/organization/{organizationId}/incident-trends")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<IncidentTrendResponse>> getOrganizationIncidentTrends(
            @PathVariable Long organizationId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        IncidentTrendResponse trends = dashboardService.getOrganizationIncidentTrends(organizationId, startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<IncidentTrendResponse>builder()
                        .success(true)
                        .message("Organization incident trends fetched successfully")
                        .data(trends)
                        .build()
        );
    }

    @GetMapping("/vulnerability-aging")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<VulnerabilityAgingResponse>> getVulnerabilityAging(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        VulnerabilityAgingResponse aging = dashboardService.getVulnerabilityAging(startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<VulnerabilityAgingResponse>builder()
                        .success(true)
                        .message("Vulnerability aging metrics fetched successfully")
                        .data(aging)
                        .build()
        );
    }

    @GetMapping("/organization/{organizationId}/vulnerability-aging")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<VulnerabilityAgingResponse>> getOrganizationVulnerabilityAging(
            @PathVariable Long organizationId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        VulnerabilityAgingResponse aging = dashboardService.getOrganizationVulnerabilityAging(organizationId, startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<VulnerabilityAgingResponse>builder()
                        .success(true)
                        .message("Organization vulnerability aging metrics fetched successfully")
                        .data(aging)
                        .build()
        );
    }

    @GetMapping("/incident-aging")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<IncidentAgingResponse>> getIncidentAging(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        IncidentAgingResponse aging = dashboardService.getIncidentAging(startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<IncidentAgingResponse>builder()
                        .success(true)
                        .message("Incident aging metrics fetched successfully")
                        .data(aging)
                        .build()
        );
    }

    @GetMapping("/organization/{organizationId}/incident-aging")
    @PreAuthorize(
            "hasAnyRole('ADMIN','ANALYST','MANAGER')"
    )
    public ResponseEntity<ApiResponse<IncidentAgingResponse>> getOrganizationIncidentAging(
            @PathVariable Long organizationId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate endDate
    ) {

        IncidentAgingResponse aging = dashboardService.getOrganizationIncidentAging(organizationId, startDate, endDate);

        return ResponseEntity.ok(
                ApiResponse.<IncidentAgingResponse>builder()
                        .success(true)
                        .message("Organization incident aging metrics fetched successfully")
                        .data(aging)
                        .build()
        );
    }
}