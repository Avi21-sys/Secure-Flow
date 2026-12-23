package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.common.response.ApiResponse;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.common.util.DateRangeValidator;
import com.secureflow.secureflow_backend.common.util.MttrCalculator;
import com.secureflow.secureflow_backend.common.util.TrendCalculator;
import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingProjectionDto;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentTrendResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityAgingProjectionDto;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityAgingResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatus;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityStatusHistoryRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.*;
import java.util.Arrays;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class DashboardServiceImpl implements DashboardService {

    private final ProjectRepository projectRepository;

    private final VulnerabilityRespository vulnerabilityRepository;

    private final VulnerabilityStatusHistoryRepository vulnerabilityStatusHistoryRepository;

    private final IncidentRepository incidentRepository;

    private final OrganizationMembershipService organizationMembershipService;

    private final ProjectMembershipService projectMembershipService;


    @Override
    public DashboardResponse getDashboard() {
        return getDashboard(null, null);
    }

    @Override
    public DashboardResponse getDashboard(LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        Long currentUserId = SecurityUtils.getCurrentUserId();

        // Get user's project IDs
        List<Long> projectIds = projectMembershipService.getUserProjectIds(currentUserId);

        // If user has no project memberships, return empty dashboard
        if (projectIds.isEmpty()) {
            return DashboardResponse.builder()
                    .totalProjects(0L)
                    .totalVulnerabilities(0L)
                    .criticalVulnerabilities(0L)
                    .highVulnerabilities(0L)
                    .mediumVulnerabilities(0L)
                    .lowVulnerabilities(0L)
                    .totalIncidents(0L)
                    .openIncidents(0L)
                    .resolvedIncidents(0L)
                    .riskScore(100.0)
                    .vulnerabilityMttrHours(0.0)
                    .incidentMttrHours(0.0)
                    .build();
        }

        // totalProjects is independent of date range
        long totalProjects = projectRepository.countByIdIn(projectIds);

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : null;
        // endDate is inclusive, so use start of next day as exclusive upper bound
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : null;

        long totalVulnerabilities;
        long critical;
        long high;
        long medium;
        long low;

        long totalIncidents;
        long openIncidents;
        long resolvedIncidents;

        double vulnerabilityMttrHours;
        double incidentMttrHours;

        if (startDateTime != null && endDateTime != null) {
            // Date range filtering enabled
            totalVulnerabilities = vulnerabilityRepository.countByProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
            critical = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.CRITICAL, startDateTime, endDateTime);
            high = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.HIGH, startDateTime, endDateTime);
            medium = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.MEDIUM, startDateTime, endDateTime);
            low = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.LOW, startDateTime, endDateTime);

            totalIncidents = incidentRepository.countByVulnerabilityProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
            openIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(projectIds, IncidentStatus.OPEN, startDateTime, endDateTime);
            resolvedIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(projectIds, IncidentStatus.RESOLVED, startDateTime, endDateTime);

            // MTTR calculations using projection queries (read-only, no entity hydration)
            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        } else {
            // No date range - use existing behavior
            totalVulnerabilities = vulnerabilityRepository.countByProjectIdIn(projectIds);
            critical = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.CRITICAL);
            high = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.HIGH);
            medium = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.MEDIUM);
            low = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.LOW);

            totalIncidents = incidentRepository.countByVulnerabilityProjectIdIn(projectIds);
            openIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatus(projectIds, IncidentStatus.OPEN);
            resolvedIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatus(projectIds, IncidentStatus.RESOLVED);

            // MTTR calculations using projection queries (read-only, no entity hydration)
            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdIn(projectIds);
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdIn(projectIds);

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        }

        double riskScore = calculateRiskScore(critical, high, medium);

        return DashboardResponse.builder()
                .totalProjects(totalProjects)
                .totalVulnerabilities(totalVulnerabilities)
                .criticalVulnerabilities(critical)
                .highVulnerabilities(high)
                .mediumVulnerabilities(medium)
                .lowVulnerabilities(low)
                .totalIncidents(totalIncidents)
                .openIncidents(openIncidents)
                .resolvedIncidents(resolvedIncidents)
                .riskScore(riskScore)
                .vulnerabilityMttrHours(vulnerabilityMttrHours)
                .incidentMttrHours(incidentMttrHours)
                .build();
    }


    private double calculateRiskScore(
            long critical,
            long high,
            long medium
    ){

        double risk =
                (critical * 5)
                        +
                        (high * 3)
                        +
                        (medium * 1);


        double score =
                100 - risk;


        if(score < 0){
            return 0;
        }


        return score;

    }


    @Override
    public VulnerabilityTrendResponse getVulnerabilityTrends(LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        Long currentUserId = SecurityUtils.getCurrentUserId();

        // Get user's project IDs
        List<Long> projectIds = projectMembershipService.getUserProjectIds(currentUserId);

        // If user has no project memberships, return empty trends
        if (projectIds.isEmpty()) {
            return buildEmptyTrends(startDate, endDate);
        }

        // Determine granularity based on date range
        TrendCalculator.Granularity granularity;
        if (startDate != null && endDate != null) {
            granularity = TrendCalculator.determineGranularity(startDate, endDate);
        } else {
            // Default to monthly for no date range (show all history)
            granularity = TrendCalculator.Granularity.MONTHLY;
        }

        LocalDate effectiveStartDate = startDate != null ? startDate : LocalDate.now().minusYears(1);
        LocalDate effectiveEndDate = endDate != null ? endDate : LocalDate.now();

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : effectiveStartDate.atStartOfDay();
        // endDate is inclusive, so use start of next day as exclusive upper bound
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : effectiveEndDate.plusDays(1).atStartOfDay();

        // Fetch opened timestamps (vulnerabilities created)
        List<LocalDateTime> openedTimestamps;
        if (startDate != null && endDate != null) {
            openedTimestamps = vulnerabilityRepository.findOpenedTimestampsByProjectIdsAndDateRange(projectIds, startDateTime, endDateTime);
        } else {
            openedTimestamps = vulnerabilityRepository.findOpenedTimestampsByProjectIds(projectIds);
        }

        // Fetch resolved timestamps from status history (transitions to RESOLVED)
        List<LocalDateTime> resolvedTimestamps;
        if (startDate != null && endDate != null) {
            resolvedTimestamps = vulnerabilityStatusHistoryRepository.findResolvedTimestampsByProjectIdsAndDateRange(projectIds, startDateTime, endDateTime);
        } else {
            resolvedTimestamps = vulnerabilityStatusHistoryRepository.findResolvedTimestampsByProjectIds(projectIds);
        }

        // Calculate trends using the calculator
        List<VulnerabilityTrendResponse.TrendDataPoint> openedTrend = TrendCalculator.calculateTrend(
                openedTimestamps, effectiveStartDate, effectiveEndDate, granularity
        );
        List<VulnerabilityTrendResponse.TrendDataPoint> resolvedTrend = TrendCalculator.calculateTrend(
                resolvedTimestamps, effectiveStartDate, effectiveEndDate, granularity
        );

        return VulnerabilityTrendResponse.builder()
                .opened(openedTrend)
                .resolved(resolvedTrend)
                .startDate(effectiveStartDate)
                .endDate(effectiveEndDate)
                .granularity(granularity.name())
                .build();
    }

    @Override
    public IncidentTrendResponse getIncidentTrends(LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        Long currentUserId = SecurityUtils.getCurrentUserId();

        // Get user's project IDs
        List<Long> projectIds = projectMembershipService.getUserProjectIds(currentUserId);

        // Effective date range: when no date range is supplied, use the last 365 days
        LocalDate effectiveStartDate = startDate != null ? startDate : LocalDate.now().minusYears(1);
        LocalDate effectiveEndDate = endDate != null ? endDate : LocalDate.now();

        // Determine granularity based on date range; default to MONTHLY for no date range
        TrendCalculator.Granularity granularity;
        if (startDate != null && endDate != null) {
            granularity = TrendCalculator.determineGranularity(startDate, endDate);
        } else {
            granularity = TrendCalculator.Granularity.MONTHLY;
        }

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : effectiveStartDate.atStartOfDay();
        // endDate is inclusive, so use start of next day as exclusive upper bound
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : effectiveEndDate.plusDays(1).atStartOfDay();

        // Incident has no status history, so opened/closed timestamps come from
        // createdAt / resolvedAt columns and resolved trends represent the latest
        // stored resolvedAt timestamp per incident (resolvedAt >= createdAt only).
        List<LocalDateTime> openedTimestamps = List.of();
        List<LocalDateTime> resolvedTimestamps = List.of();

        if (!projectIds.isEmpty()) {
            if (startDate != null && endDate != null) {
                openedTimestamps = incidentRepository.findOpenedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
                resolvedTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdInAndResolvedAtBetween(projectIds, startDateTime, endDateTime);
            } else {
                openedTimestamps = incidentRepository.findOpenedTimestampsByVulnerabilityProjectIdIn(projectIds);
                resolvedTimestamps = incidentRepository.findResolvedAtTimestampsByVulnerabilityProjectIdIn(projectIds);
            }
        }

        // Calculate trends using the generic TrendCalculator overload, mapping to IncidentTrendResponse.TrendDataPoint
        List<IncidentTrendResponse.TrendDataPoint> openedTrend = TrendCalculator.calculateTrend(
                openedTimestamps,
                effectiveStartDate,
                effectiveEndDate,
                granularity,
                (periodStart, periodEnd, count) -> IncidentTrendResponse.TrendDataPoint.builder()
                        .periodStart(periodStart)
                        .periodEnd(periodEnd)
                        .count(count)
                        .build()
        );
        List<IncidentTrendResponse.TrendDataPoint> resolvedTrend = TrendCalculator.calculateTrend(
                resolvedTimestamps,
                effectiveStartDate,
                effectiveEndDate,
                granularity,
                (periodStart, periodEnd, count) -> IncidentTrendResponse.TrendDataPoint.builder()
                        .periodStart(periodStart)
                        .periodEnd(periodEnd)
                        .count(count)
                        .build()
        );

        return IncidentTrendResponse.builder()
                .opened(openedTrend)
                .resolved(resolvedTrend)
                .startDate(effectiveStartDate)
                .endDate(effectiveEndDate)
                .granularity(granularity.name())
                .build();
    }

    private VulnerabilityTrendResponse buildEmptyTrends(LocalDate startDate, LocalDate endDate) {
        LocalDate effectiveStartDate = startDate != null ? startDate : LocalDate.now().minusYears(1);
        LocalDate effectiveEndDate = endDate != null ? endDate : LocalDate.now();
        TrendCalculator.Granularity granularity = TrendCalculator.determineGranularity(effectiveStartDate, effectiveEndDate);

        List<VulnerabilityTrendResponse.TrendDataPoint> emptyTrend = TrendCalculator.calculateTrend(
                List.of(), effectiveStartDate, effectiveEndDate, granularity
        );

        return VulnerabilityTrendResponse.builder()
                .opened(emptyTrend)
                .resolved(emptyTrend)
                .startDate(effectiveStartDate)
                .endDate(effectiveEndDate)
                .granularity(granularity.name())
                .build();
    }

    @Override
    public VulnerabilityAgingResponse getVulnerabilityAging(LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        Long currentUserId = SecurityUtils.getCurrentUserId();
        // Get user's project IDs - matches DashboardServiceImpl.getDashboard() scope
        List<Long> projectIds = projectMembershipService.getUserProjectIds(currentUserId);

        // Use a consistent reference time so records near bucket boundaries
        // are classified consistently during one response
        LocalDateTime now = LocalDateTime.now();

        return calculateVulnerabilityAging(projectIds, now, startDate, endDate);
    }

    @Override
    public VulnerabilityAgingResponse getOrganizationVulnerabilityAging(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        // Validate organization membership first
        validateOrganizationMembership(organizationId);

        // Get project IDs for the organization - matches
        // DashboardServiceImpl.getOrganizationDashboard() scope
        List<Long> projectIds = getProjectIdsForOrganization(organizationId);

        // Use a consistent reference time so records near bucket boundaries
        // are classified consistently during one response
        LocalDateTime now = LocalDateTime.now();

        return calculateVulnerabilityAging(projectIds, now, startDate, endDate);
    }

    @Override
    public DashboardResponse getOrganizationDashboard(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        // Validate organization membership first
        validateOrganizationMembership(organizationId);

        // Get project IDs for the organization
        List<Long> projectIds = getProjectIdsForOrganization(organizationId);

        // If organization has no projects, return empty dashboard
        if (projectIds.isEmpty()) {
            return DashboardResponse.builder()
                    .totalProjects(0L)
                    .totalVulnerabilities(0L)
                    .criticalVulnerabilities(0L)
                    .highVulnerabilities(0L)
                    .mediumVulnerabilities(0L)
                    .lowVulnerabilities(0L)
                    .totalIncidents(0L)
                    .openIncidents(0L)
                    .resolvedIncidents(0L)
                    .riskScore(100.0)
                    .vulnerabilityMttrHours(0.0)
                    .incidentMttrHours(0.0)
                    .build();
        }

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : null;
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : null;

        long totalProjects = projectRepository.countByIdIn(projectIds);

        long totalVulnerabilities;
        long critical;
        long high;
        long medium;
        long low;

        long totalIncidents;
        long openIncidents;
        long resolvedIncidents;

        double vulnerabilityMttrHours;
        double incidentMttrHours;

        if (startDateTime != null && endDateTime != null) {
            totalVulnerabilities = vulnerabilityRepository.countByProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
            critical = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.CRITICAL, startDateTime, endDateTime);
            high = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.HIGH, startDateTime, endDateTime);
            medium = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.MEDIUM, startDateTime, endDateTime);
            low = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(projectIds, Severity.LOW, startDateTime, endDateTime);

            totalIncidents = incidentRepository.countByVulnerabilityProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
            openIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(projectIds, IncidentStatus.OPEN, startDateTime, endDateTime);
            resolvedIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(projectIds, IncidentStatus.RESOLVED, startDateTime, endDateTime);

            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        } else {
            totalVulnerabilities = vulnerabilityRepository.countByProjectIdIn(projectIds);
            critical = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.CRITICAL);
            high = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.HIGH);
            medium = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.MEDIUM);
            low = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.LOW);

            totalIncidents = incidentRepository.countByVulnerabilityProjectIdIn(projectIds);
            openIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatus(projectIds, IncidentStatus.OPEN);
            resolvedIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatus(projectIds, IncidentStatus.RESOLVED);

            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdIn(projectIds);
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdIn(projectIds);

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        }

        double riskScore = calculateRiskScore(critical, high, medium);

        return DashboardResponse.builder()
                .totalProjects(totalProjects)
                .totalVulnerabilities(totalVulnerabilities)
                .criticalVulnerabilities(critical)
                .highVulnerabilities(high)
                .mediumVulnerabilities(medium)
                .lowVulnerabilities(low)
                .totalIncidents(totalIncidents)
                .openIncidents(openIncidents)
                .resolvedIncidents(resolvedIncidents)
                .riskScore(riskScore)
                .vulnerabilityMttrHours(vulnerabilityMttrHours)
                .incidentMttrHours(incidentMttrHours)
                .build();
    }

    @Override
    public VulnerabilityTrendResponse getOrganizationVulnerabilityTrends(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        // Validate organization membership first
        validateOrganizationMembership(organizationId);

        // Get project IDs for the organization
        List<Long> projectIds = getProjectIdsForOrganization(organizationId);

        // Determine granularity based on date range
        TrendCalculator.Granularity granularity;
        if (startDate != null && endDate != null) {
            granularity = TrendCalculator.determineGranularity(startDate, endDate);
        } else {
            granularity = TrendCalculator.Granularity.MONTHLY;
        }

        LocalDate effectiveStartDate = startDate != null ? startDate : LocalDate.now().minusYears(1);
        LocalDate effectiveEndDate = endDate != null ? endDate : LocalDate.now();

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : effectiveStartDate.atStartOfDay();
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : effectiveEndDate.plusDays(1).atStartOfDay();

        // Fetch opened timestamps (vulnerabilities created)
        List<LocalDateTime> openedTimestamps;
        if (startDate != null && endDate != null) {
            openedTimestamps = vulnerabilityRepository.findOpenedTimestampsByProjectIdsAndDateRange(projectIds, startDateTime, endDateTime);
        } else {
            openedTimestamps = vulnerabilityRepository.findOpenedTimestampsByProjectIds(projectIds);
        }

        // Fetch resolved timestamps from status history (transitions to RESOLVED)
        List<LocalDateTime> resolvedTimestamps;
        if (startDate != null && endDate != null) {
            resolvedTimestamps = vulnerabilityStatusHistoryRepository.findResolvedTimestampsByProjectIdsAndDateRange(projectIds, startDateTime, endDateTime);
        } else {
            resolvedTimestamps = vulnerabilityStatusHistoryRepository.findResolvedTimestampsByProjectIds(projectIds);
        }

        // Calculate trends using the calculator
        List<VulnerabilityTrendResponse.TrendDataPoint> openedTrend = TrendCalculator.calculateTrend(
                openedTimestamps, effectiveStartDate, effectiveEndDate, granularity
        );
        List<VulnerabilityTrendResponse.TrendDataPoint> resolvedTrend = TrendCalculator.calculateTrend(
                resolvedTimestamps, effectiveStartDate, effectiveEndDate, granularity
        );

        return VulnerabilityTrendResponse.builder()
                .opened(openedTrend)
                .resolved(resolvedTrend)
                .startDate(effectiveStartDate)
                .endDate(effectiveEndDate)
                .granularity(granularity.name())
                .build();
    }

    @Override
    public IncidentTrendResponse getOrganizationIncidentTrends(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        // Validate organization membership first
        validateOrganizationMembership(organizationId);

        // Get project IDs for the organization
        List<Long> projectIds = getProjectIdsForOrganization(organizationId);

        // Effective date range: when no date range is supplied, use the last 365 days
        LocalDate effectiveStartDate = startDate != null ? startDate : LocalDate.now().minusYears(1);
        LocalDate effectiveEndDate = endDate != null ? endDate : LocalDate.now();

        // Determine granularity based on date range; default to MONTHLY for no date range
        TrendCalculator.Granularity granularity;
        if (startDate != null && endDate != null) {
            granularity = TrendCalculator.determineGranularity(startDate, endDate);
        } else {
            granularity = TrendCalculator.Granularity.MONTHLY;
        }

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : effectiveStartDate.atStartOfDay();
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : effectiveEndDate.plusDays(1).atStartOfDay();

        // Incident has no status history, so opened/closed timestamps come from
        // createdAt / resolvedAt columns and resolved trends represent the latest
        // stored resolvedAt timestamp per incident (resolvedAt >= createdAt only).
        List<LocalDateTime> openedTimestamps = List.of();
        List<LocalDateTime> resolvedTimestamps = List.of();

        if (!projectIds.isEmpty()) {
            if (startDate != null && endDate != null) {
                openedTimestamps = incidentRepository.findOpenedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(projectIds, startDateTime, endDateTime);
                resolvedTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdInAndResolvedAtBetween(projectIds, startDateTime, endDateTime);
            } else {
                openedTimestamps = incidentRepository.findOpenedTimestampsByVulnerabilityProjectIdIn(projectIds);
                resolvedTimestamps = incidentRepository.findResolvedAtTimestampsByVulnerabilityProjectIdIn(projectIds);
            }
        }

        // Calculate trends using the generic TrendCalculator overload, mapping to IncidentTrendResponse.TrendDataPoint
        List<IncidentTrendResponse.TrendDataPoint> openedTrend = TrendCalculator.calculateTrend(
                openedTimestamps,
                effectiveStartDate,
                effectiveEndDate,
                granularity,
                (periodStart, periodEnd, count) -> IncidentTrendResponse.TrendDataPoint.builder()
                        .periodStart(periodStart)
                        .periodEnd(periodEnd)
                        .count(count)
                        .build()
        );
        List<IncidentTrendResponse.TrendDataPoint> resolvedTrend = TrendCalculator.calculateTrend(
                resolvedTimestamps,
                effectiveStartDate,
                effectiveEndDate,
                granularity,
                (periodStart, periodEnd, count) -> IncidentTrendResponse.TrendDataPoint.builder()
                        .periodStart(periodStart)
                        .periodEnd(periodEnd)
                        .count(count)
                        .build()
        );

        return IncidentTrendResponse.builder()
                .opened(openedTrend)
                .resolved(resolvedTrend)
                .startDate(effectiveStartDate)
                .endDate(effectiveEndDate)
                .granularity(granularity.name())
                .build();
    }

    /**
     * Shared calculation method for vulnerability aging metrics.
     * Computes bucket counts, severity breakdown, oldest and average age.
     * Handles empty project ID list without executing an IN query.
     */
    private VulnerabilityAgingResponse calculateVulnerabilityAging(
            List<Long> projectIds,
            LocalDateTime now,
            LocalDate startDate,
            LocalDate endDate
    ) {
        VulnerabilityAgingResponse response = VulnerabilityAgingResponse.zeroResponse();

        // If no project IDs, return zero response (no need to execute IN query)
        if (projectIds == null || projectIds.isEmpty()) {
            return response;
        }

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : null;
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : null;

        // Fetch unresolved (NOT RESOLVED, NOT CLOSED) vulnerabilities with severity
        // using the repository projection query
        List<VulnerabilityAgingProjectionDto> agingData;
        if (startDateTime != null && endDateTime != null) {
            agingData = vulnerabilityRepository.findUnresolvedSeverityByProjectIdsInAndDateRange(
                    projectIds,
                    List.of(VulnerabilityStatus.RESOLVED, VulnerabilityStatus.CLOSED),
                    startDateTime,
                    endDateTime
            );
        } else {
            agingData = vulnerabilityRepository.findUnresolvedSeverityByProjectIdsInAndDateRange(
                    projectIds,
                    List.of(VulnerabilityStatus.RESOLVED, VulnerabilityStatus.CLOSED),
                    null,
                    null
            );
        }

        // Bucket counts: 0-7, 8-30, 31-60, 61-90, over-90
        long[] bucketCounts = {0L, 0L, 0L, 0L, 0L};
        // Severity bucket counts: [severityIndex][bucketIndex]
        long[][] severityBucketCounts = new long[4][5];
        // Initialize severity bucket counts
        Arrays.fill(severityBucketCounts[0], 0L);
        Arrays.fill(severityBucketCounts[1], 0L);
        Arrays.fill(severityBucketCounts[2], 0L);
        Arrays.fill(severityBucketCounts[3], 0L);

        long oldestAgeDays = 0;
        long totalAgeDays = 0;
        long ageCount = 0;

        // Severity index mapping: CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3
        String[] severityNames = {"CRITICAL", "HIGH", "MEDIUM", "LOW"};

        for (VulnerabilityAgingProjectionDto record : agingData) {
            LocalDateTime createdAt = record.getCreatedAt();
            Severity severity = record.getSeverity();

            // Clamp negative ages (future createdAt) to zero
            long ageDays;
            if (createdAt.isAfter(now)) {
                ageDays = 0;
            } else {
                // Completed elapsed days
                ageDays = now.toLocalDate().toEpochDay() - createdAt.toLocalDate().toEpochDay();
            }

            // Update oldest age
            if (ageCount == 0 || ageDays > oldestAgeDays) {
                oldestAgeDays = ageDays;
            }

            // Add to total for average
            totalAgeDays += ageDays;
            ageCount++;

            // Assign to bucket based on completed days
            if (ageDays <= 7) {
                bucketCounts[0]++;
                // Add to severity bucket
                int sevIndex = getSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][0]++;
                }
            } else if (ageDays <= 30) {
                bucketCounts[1]++;
                int sevIndex = getSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][1]++;
                }
            } else if (ageDays <= 60) {
                bucketCounts[2]++;
                int sevIndex = getSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][2]++;
                }
            } else if (ageDays <= 90) {
                bucketCounts[3]++;
                int sevIndex = getSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][3]++;
                }
            } else {
                // over-90-days
                bucketCounts[4]++;
                int sevIndex = getSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][4]++;
                }
            }
        }

        // Set bucket counts on response
        response.getAgingBuckets().put("0-7 days", bucketCounts[0]);
        response.getAgingBuckets().put("8-30 days", bucketCounts[1]);
        response.getAgingBuckets().put("31-60 days", bucketCounts[2]);
        response.getAgingBuckets().put("61-90 days", bucketCounts[3]);
        response.getAgingBuckets().put("over-90-days", bucketCounts[4]);

        // Set severity bucket counts on response
        for (int i = 0; i < severityNames.length; i++) {
            String sevName = severityNames[i];
            Map<String, Long> severityBuckets = new LinkedHashMap<>();
            severityBuckets.put("0-7 days", severityBucketCounts[i][0]);
            severityBuckets.put("8-30 days", severityBucketCounts[i][1]);
            severityBuckets.put("31-60 days", severityBucketCounts[i][2]);
            severityBuckets.put("61-90 days", severityBucketCounts[i][3]);
            severityBuckets.put("over-90-days", severityBucketCounts[i][4]);
            response.getAgingBucketsBySeverity().put(sevName, severityBuckets);
        }

        // Set oldest and average age
        response.setOldestUnresolvedAgeDays(oldestAgeDays);
        if (ageCount > 0) {
            double averageDays = (double) totalAgeDays / ageCount;
            // Round to two decimal places using BigDecimal
            BigDecimal avg = BigDecimal.valueOf(averageDays)
                    .setScale(2, RoundingMode.HALF_UP);
            response.setAverageUnresolvedAgeDays(avg.doubleValue());
        } else {
            response.setAverageUnresolvedAgeDays(0.0);
        }

        response.setTotalUnresolvedVulnerabilities(ageCount);

        return response;
    }

    /**
     * Get the severity index for a given vulnerability severity.
     * Maps Severity enum to 0=CRITICAL, 1=HIGH, 2=MEDIUM, 3=LOW.
     */
    private int getSeverityIndex(Severity severity, String[] severityNames) {
        for (int i = 0; i < severityNames.length; i++) {
            if (severityNames[i].equals(severity.name())) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Validates that the current user is a member of the specified organization.
     * Throws ForbiddenException if not a member.
     */
    private void validateOrganizationMembership(Long organizationId) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        if (!organizationMembershipService.isUserMemberOfOrganization(currentUserId, organizationId)) {
            throw new com.secureflow.secureflow_backend.common.exception.ForbiddenException(
                    "You are not a member of this organization"
            );
        }
    }

    /**
     * Retrieves project IDs for the given organization.
     * Returns empty list if organization has no projects.
     */
    private List<Long> getProjectIdsForOrganization(Long organizationId) {
        return projectRepository.findByOrganizationId(organizationId)
                .stream()
                .map(project -> project.getId())
                .collect(Collectors.toList());
    }

    @Override
    public IncidentAgingResponse getIncidentAging(LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        Long currentUserId = SecurityUtils.getCurrentUserId();
        // Get user's project IDs - matches DashboardServiceImpl.getDashboard() scope
        List<Long> projectIds = projectMembershipService.getUserProjectIds(currentUserId);

        // Use a consistent reference time so records near bucket boundaries
        // are classified consistently during one response
        LocalDateTime now = LocalDateTime.now();

        return calculateIncidentAging(projectIds, now, startDate, endDate);
    }

    @Override
    public IncidentAgingResponse getOrganizationIncidentAging(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        // Validate organization membership first
        validateOrganizationMembership(organizationId);

        // Get project IDs for the organization - matches
        // DashboardServiceImpl.getOrganizationDashboard() scope
        List<Long> projectIds = getProjectIdsForOrganization(organizationId);

        // Use a consistent reference time so records near bucket boundaries
        // are classified consistently during one response
        LocalDateTime now = LocalDateTime.now();

        return calculateIncidentAging(projectIds, now, startDate, endDate);
    }

    /**
     * Shared calculation method for incident aging metrics.
     * Computes bucket counts, severity breakdown, oldest and average age.
     * Handles empty project ID list without executing an IN query.
     */
    private IncidentAgingResponse calculateIncidentAging(
            List<Long> projectIds,
            LocalDateTime now,
            LocalDate startDate,
            LocalDate endDate
    ) {
        IncidentAgingResponse response = IncidentAgingResponse.zeroResponse();

        // If no project IDs, return zero response (no need to execute IN query)
        if (projectIds == null || projectIds.isEmpty()) {
            return response;
        }

        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : null;
        LocalDateTime endDateTime = endDate != null ? endDate.plusDays(1).atStartOfDay() : null;

        // Fetch unresolved (NOT RESOLVED, NOT CLOSED) incidents with severity
        // using the repository projection query
        List<IncidentAgingProjectionDto> agingData;
        if (startDateTime != null && endDateTime != null) {
            agingData = incidentRepository.findUnresolvedSeverityByProjectIdsInAndDateRange(
                    projectIds,
                    List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                    startDateTime,
                    endDateTime
            );
        } else {
            agingData = incidentRepository.findUnresolvedSeverityByProjectIdsInAndDateRange(
                    projectIds,
                    List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                    null,
                    null
            );
        }

        // Bucket counts: 0-7, 8-30, 31-60, 61-90, over-90
        long[] bucketCounts = {0L, 0L, 0L, 0L, 0L};
        // Severity bucket counts: [severityIndex][bucketIndex]
        long[][] severityBucketCounts = new long[4][5];
        // Initialize severity bucket counts
        Arrays.fill(severityBucketCounts[0], 0L);
        Arrays.fill(severityBucketCounts[1], 0L);
        Arrays.fill(severityBucketCounts[2], 0L);
        Arrays.fill(severityBucketCounts[3], 0L);

        long oldestAgeDays = 0;
        long totalAgeDays = 0;
        long ageCount = 0;

        // Severity index mapping: CRITICAL=0, HIGH=1, MEDIUM=2, LOW=3
        // Maps IncidentSeverity P1_CRITICAL->CRITICAL, P2_HIGH->HIGH, P3_MEDIUM->MEDIUM, P4_LOW->LOW
        String[] severityNames = {"CRITICAL", "HIGH", "MEDIUM", "LOW"};

        for (IncidentAgingProjectionDto record : agingData) {
            LocalDateTime createdAt = record.getCreatedAt();
            IncidentSeverity severity = record.getSeverity();

            // Clamp negative ages (future createdAt) to zero
            long ageDays;
            if (createdAt.isAfter(now)) {
                ageDays = 0;
            } else {
                // Completed elapsed days
                ageDays = now.toLocalDate().toEpochDay() - createdAt.toLocalDate().toEpochDay();
            }

            // Update oldest age
            if (ageCount == 0 || ageDays > oldestAgeDays) {
                oldestAgeDays = ageDays;
            }

            // Add to total for average
            totalAgeDays += ageDays;
            ageCount++;

            // Assign to bucket based on completed days
            if (ageDays <= 7) {
                bucketCounts[0]++;
                // Add to severity bucket
                int sevIndex = getIncidentSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][0]++;
                }
            } else if (ageDays <= 30) {
                bucketCounts[1]++;
                int sevIndex = getIncidentSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][1]++;
                }
            } else if (ageDays <= 60) {
                bucketCounts[2]++;
                int sevIndex = getIncidentSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][2]++;
                }
            } else if (ageDays <= 90) {
                bucketCounts[3]++;
                int sevIndex = getIncidentSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][3]++;
                }
            } else {
                // over-90-days
                bucketCounts[4]++;
                int sevIndex = getIncidentSeverityIndex(severity, severityNames);
                if (sevIndex >= 0) {
                    severityBucketCounts[sevIndex][4]++;
                }
            }
        }

        // Set bucket counts on response
        response.getAgingBuckets().put("0-7 days", bucketCounts[0]);
        response.getAgingBuckets().put("8-30 days", bucketCounts[1]);
        response.getAgingBuckets().put("31-60 days", bucketCounts[2]);
        response.getAgingBuckets().put("61-90 days", bucketCounts[3]);
        response.getAgingBuckets().put("over-90-days", bucketCounts[4]);

        // Set severity bucket counts on response
        for (int i = 0; i < severityNames.length; i++) {
            String sevName = severityNames[i];
            Map<String, Long> severityBuckets = new LinkedHashMap<>();
            severityBuckets.put("0-7 days", severityBucketCounts[i][0]);
            severityBuckets.put("8-30 days", severityBucketCounts[i][1]);
            severityBuckets.put("31-60 days", severityBucketCounts[i][2]);
            severityBuckets.put("61-90 days", severityBucketCounts[i][3]);
            severityBuckets.put("over-90-days", severityBucketCounts[i][4]);
            response.getAgingBucketsBySeverity().put(sevName, severityBuckets);
        }

        // Set oldest and average age
        response.setOldestUnresolvedAgeDays(oldestAgeDays);
        if (ageCount > 0) {
            double averageDays = (double) totalAgeDays / ageCount;
            // Round to two decimal places using BigDecimal
            BigDecimal avg = BigDecimal.valueOf(averageDays)
                    .setScale(2, RoundingMode.HALF_UP);
            response.setAverageUnresolvedAgeDays(avg.doubleValue());
        } else {
            response.setAverageUnresolvedAgeDays(0.0);
        }

        response.setTotalUnresolvedIncidents(ageCount);

        return response;
    }

    /**
     * Get the severity index for a given incident severity.
     * Maps IncidentSeverity enum to 0=CRITICAL, 1=HIGH, 2=MEDIUM, 3=LOW.
     * IncidentSeverity: P1_CRITICAL, P2_HIGH, P3_MEDIUM, P4_LOW
     */
    private int getIncidentSeverityIndex(IncidentSeverity severity, String[] severityNames) {
        // Map IncidentSeverity to display names
        String displayName;
        switch (severity) {
            case P1_CRITICAL:
                displayName = "CRITICAL";
                break;
            case P2_HIGH:
                displayName = "HIGH";
                break;
            case P3_MEDIUM:
                displayName = "MEDIUM";
                break;
            case P4_LOW:
                displayName = "LOW";
                break;
            default:
                return -1;
        }
        for (int i = 0; i < severityNames.length; i++) {
            if (severityNames[i].equals(displayName)) {
                return i;
            }
        }
        return -1;
    }
}