package com.secureflow.secureflow_backend.report.service;

import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.common.util.DateRangeValidator;
import com.secureflow.secureflow_backend.common.util.MttrCalculator;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.report.dto.ReportResponse;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

@Service
@RequiredArgsConstructor
public class ReportServiceImpl implements ReportService {

    private final ProjectRepository projectRepository;

    private final VulnerabilityRespository vulnerabilityRepository;

    private final IncidentRepository incidentRepository;

    private final ProjectMembershipService projectMembershipService;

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
