package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.common.util.DateRangeValidator;
import com.secureflow.secureflow_backend.common.util.MttrCalculator;
import com.secureflow.secureflow_backend.common.util.TrendCalculator;
import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentTrendResponse;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityTrendResponse;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityStatusHistoryRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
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
    public DashboardResponse getOrganizationDashboard(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        // Validate organization membership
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

    @Override
    public VulnerabilityTrendResponse getOrganizationVulnerabilityTrends(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        // Validate organization membership
        validateOrganizationMembership(organizationId);

        // Get project IDs for the organization
        List<Long> projectIds = getProjectIdsForOrganization(organizationId);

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

        // If organization has no projects, return empty trends
        List<LocalDateTime> openedTimestamps = List.of();
        List<LocalDateTime> resolvedTimestamps = List.of();

        if (!projectIds.isEmpty()) {
            // Fetch opened timestamps (vulnerabilities created)
            if (startDate != null && endDate != null) {
                openedTimestamps = vulnerabilityRepository.findOpenedTimestampsByProjectIdsAndDateRange(projectIds, startDateTime, endDateTime);
            } else {
                openedTimestamps = vulnerabilityRepository.findOpenedTimestampsByProjectIds(projectIds);
            }

            // Fetch resolved timestamps from status history (transitions to RESOLVED)
            if (startDate != null && endDate != null) {
                resolvedTimestamps = vulnerabilityStatusHistoryRepository.findResolvedTimestampsByProjectIdsAndDateRange(projectIds, startDateTime, endDateTime);
            } else {
                resolvedTimestamps = vulnerabilityStatusHistoryRepository.findResolvedTimestampsByProjectIds(projectIds);
            }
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

        // Validate organization membership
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
}