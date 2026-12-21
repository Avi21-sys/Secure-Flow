package com.secureflow.secureflow_backend.report.service;

import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.common.util.DateRangeValidator;
import com.secureflow.secureflow_backend.common.util.MttrCalculator;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.report.dto.OrganizationReportResponse;
import com.secureflow.secureflow_backend.report.dto.ReportResponse;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class ReportServiceImpl implements ReportService {

    private final ProjectRepository projectRepository;

    private final VulnerabilityRespository vulnerabilityRepository;

    private final IncidentRepository incidentRepository;

    private final ProjectMembershipService projectMembershipService;

    private final OrganizationMembershipService organizationMembershipService;

    private final OrganizationRepository organizationRepository;

    @Override
    public ReportResponse generateSecurityReport(Long projectId) {
        return generateSecurityReport(projectId, null, null);
    }

    @Override
    public ReportResponse generateSecurityReport(Long projectId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        Long currentUserId = SecurityUtils.getCurrentUserId();

        Project project = projectRepository.findById(projectId)
                .orElseThrow(() ->
                        new ResourceNotFoundException(
                                "Project not found with id: " + projectId
                        )
                );

        if (!projectMembershipService.isUserMemberOfProject(currentUserId, projectId)) {
            throw new ForbiddenException("You do not have access to this project's reports");
        }

        // Start date is inclusive; end date is inclusive, so use the start of the
        // next day as the exclusive upper bound (same convention as Task 9.1).
        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : null;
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

        List<Long> projectIds = List.of(projectId);

        if (startDateTime != null && endDateTime != null) {
            // Date range filtering enabled
            totalVulnerabilities = vulnerabilityRepository.countByProjectIdInAndCreatedAtBetween(
                    projectIds, startDateTime, endDateTime
            );

            critical = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                    projectIds, Severity.CRITICAL, startDateTime, endDateTime
            );
            high = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                    projectIds, Severity.HIGH, startDateTime, endDateTime
            );
            medium = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                    projectIds, Severity.MEDIUM, startDateTime, endDateTime
            );
            low = vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                    projectIds, Severity.LOW, startDateTime, endDateTime
            );

            totalIncidents = incidentRepository.countByVulnerabilityProjectIdInAndCreatedAtBetween(
                    projectIds, startDateTime, endDateTime
            );
            openIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(
                    projectIds, IncidentStatus.OPEN, startDateTime, endDateTime
            );
            resolvedIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(
                    projectIds, IncidentStatus.RESOLVED, startDateTime, endDateTime
            );

            // MTTR calculations using projection queries (read-only, no entity hydration)
            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdInAndCreatedAtBetween(
                    projectIds, startDateTime, endDateTime
            );
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(
                    projectIds, startDateTime, endDateTime
            );

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        } else {
            // No date range - use existing behavior
            totalVulnerabilities = vulnerabilityRepository.countByProjectId(projectId);

            critical = vulnerabilityRepository.countByProjectIdAndSeverity(projectId, Severity.CRITICAL);
            high = vulnerabilityRepository.countByProjectIdAndSeverity(projectId, Severity.HIGH);
            medium = vulnerabilityRepository.countByProjectIdAndSeverity(projectId, Severity.MEDIUM);
            low = vulnerabilityRepository.countByProjectIdAndSeverity(projectId, Severity.LOW);

            totalIncidents = incidentRepository.countByVulnerabilityProjectId(projectId);
            openIncidents = incidentRepository.countByVulnerabilityProjectIdAndStatus(projectId, IncidentStatus.OPEN);
            resolvedIncidents = incidentRepository.countByVulnerabilityProjectIdAndStatus(projectId, IncidentStatus.RESOLVED);

            // MTTR calculations using projection queries (read-only, no entity hydration)
            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdIn(projectIds);
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdIn(projectIds);

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        }

        double riskScore =
                calculateRiskScore(
                        critical,
                        high,
                        medium
                );

        return ReportResponse.builder()

                .reportType("PROJECT_SECURITY")

                .projectName(project.getName())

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

                .generatedAt(LocalDateTime.now())

                .build();
    }

    @Override
    public OrganizationReportResponse generateOrganizationReport(Long organizationId, LocalDate startDate, LocalDate endDate) {
        DateRangeValidator.validate(startDate, endDate);

        Long currentUserId = SecurityUtils.getCurrentUserId();

        // Validate organization membership BEFORE retrieving any report data.
        // This ensures global ADMIN cannot bypass tenant isolation.
        if (!organizationMembershipService.isUserMemberOfOrganization(currentUserId, organizationId)) {
            throw new ForbiddenException("You do not have access to this organization's reports");
        }

        // Retrieve all projects belonging to the requested organization.
        // Derive project IDs from the organization's actual projects — never trust client-supplied IDs.
        List<Project> organizationProjects = projectRepository.findByOrganizationId(organizationId);
        List<Long> projectIds = organizationProjects.stream()
                .map(Project::getId)
                .collect(Collectors.toList());

        int totalProjects = organizationProjects.size();

        // Handle organization with no projects safely: return zero metrics and risk score 100.0
        if (projectIds.isEmpty()) {
            return OrganizationReportResponse.builder()
                    .reportType("ORGANIZATION_SECURITY")
                    .organizationName(organizationRepository.findById(organizationId).map(Organization::getName).orElse("Unknown Organization"))
                    .totalProjects((long) totalProjects)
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
                    .generatedAt(LocalDateTime.now())
                    .build();
        }

        // Date range filtering - consistent with existing project report behavior
        LocalDateTime startDateTime = startDate != null ? startDate.atStartOfDay() : null;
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
            // Date range filtering enabled - aggregate across all organization projects
            // Iterate through project IDs and sum counts, following the existing no-date-range pattern
            totalVulnerabilities = 0L;
            critical = 0L;
            high = 0L;
            medium = 0L;
            low = 0L;

            totalIncidents = 0L;
            openIncidents = 0L;
            resolvedIncidents = 0L;

            for (Long pid : projectIds) {
                totalVulnerabilities += vulnerabilityRepository.countByProjectIdInAndCreatedAtBetween(
                        List.of(pid), startDateTime, endDateTime
                );
                critical += vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                        List.of(pid), Severity.CRITICAL, startDateTime, endDateTime
                );
                high += vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                        List.of(pid), Severity.HIGH, startDateTime, endDateTime
                );
                medium += vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                        List.of(pid), Severity.MEDIUM, startDateTime, endDateTime
                );
                low += vulnerabilityRepository.countByProjectIdInAndSeverityAndCreatedAtBetween(
                        List.of(pid), Severity.LOW, startDateTime, endDateTime
                );

                totalIncidents += incidentRepository.countByVulnerabilityProjectIdInAndCreatedAtBetween(
                        List.of(pid), startDateTime, endDateTime
                );
                openIncidents += incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(
                        List.of(pid), IncidentStatus.OPEN, startDateTime, endDateTime
                );
                resolvedIncidents += incidentRepository.countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(
                        List.of(pid), IncidentStatus.RESOLVED, startDateTime, endDateTime
                );
            }

            // MTTR calculations using projection queries (read-only, no entity hydration)
            // Collect from ALL organization projects, then calculate single MTTR from combined timestamps
            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdInAndCreatedAtBetween(
                    projectIds, startDateTime, endDateTime
            );
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(
                    projectIds, startDateTime, endDateTime
            );

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        } else {
            // No date range - aggregate across all organization projects lifetime
            // Iterate through project IDs and sum counts, following the exact pattern of the
            // existing project report no-date-range behavior
            totalVulnerabilities = 0L;
            critical = 0L;
            high = 0L;
            medium = 0L;
            low = 0L;

            totalIncidents = 0L;
            openIncidents = 0L;
            resolvedIncidents = 0L;

            for (Long pid : projectIds) {
                totalVulnerabilities += vulnerabilityRepository.countByProjectId(pid);
                critical += vulnerabilityRepository.countByProjectIdAndSeverity(pid, Severity.CRITICAL);
                high += vulnerabilityRepository.countByProjectIdAndSeverity(pid, Severity.HIGH);
                medium += vulnerabilityRepository.countByProjectIdAndSeverity(pid, Severity.MEDIUM);
                low += vulnerabilityRepository.countByProjectIdAndSeverity(pid, Severity.LOW);

                totalIncidents += incidentRepository.countByVulnerabilityProjectId(pid);
                openIncidents += incidentRepository.countByVulnerabilityProjectIdAndStatus(pid, IncidentStatus.OPEN);
                resolvedIncidents += incidentRepository.countByVulnerabilityProjectIdAndStatus(pid, IncidentStatus.RESOLVED);
            }

            // MTTR calculations using projection queries (read-only, no entity hydration)
            // Collect from ALL organization projects, then calculate single MTTR from combined timestamps
            List<Object[]> vulnTimestamps = vulnerabilityRepository.findResolvedTimestampsByProjectIdIn(projectIds);
            List<Object[]> incidentTimestamps = incidentRepository.findResolvedTimestampsByVulnerabilityProjectIdIn(projectIds);

            vulnerabilityMttrHours = MttrCalculator.calculateMttrHours(vulnTimestamps);
            incidentMttrHours = MttrCalculator.calculateMttrHours(incidentTimestamps);
        }

        // Organization name - retrieve from the first project's organization
        String organizationName = organizationProjects.get(0).getOrganization().getName();

        double riskScore = calculateRiskScore(critical, high, medium);

        return OrganizationReportResponse.builder()
                .reportType("ORGANIZATION_SECURITY")
                .organizationName(organizationName)
                .totalProjects((long) totalProjects)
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
                .generatedAt(LocalDateTime.now())
                .build();
    }

    private double calculateRiskScore(
            long critical,
            long high,
            long medium
    ) {

        double risk =
                (critical * 5)
                        + (high * 3)
                        + medium;

        double score = 100 - risk;

        return Math.max(score, 0);
    }
}
