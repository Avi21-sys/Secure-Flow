package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.dashboard.dto.DashboardResponse;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
@RequiredArgsConstructor
public class DashboardServiceImpl implements DashboardService {

    private final ProjectRepository projectRepository;

    private final VulnerabilityRespository vulnerabilityRepository;

    private final IncidentRepository incidentRepository;

    private final OrganizationMembershipService organizationMembershipService;

    private final ProjectMembershipService projectMembershipService;


    @Override
    public DashboardResponse getDashboard() {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        // Get user's organization IDs
        List<Long> orgIds = organizationMembershipService.getUserOrganizationIds(currentUserId);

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
                    .build();
        }

        long totalProjects = projectRepository.countByIdIn(projectIds);

        long totalVulnerabilities = vulnerabilityRepository.countByProjectIdIn(projectIds);

        long critical = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.CRITICAL);

        long high = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.HIGH);

        long medium = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.MEDIUM);

        long low = vulnerabilityRepository.countByProjectIdInAndSeverity(projectIds, Severity.LOW);

        long totalIncidents = incidentRepository.countByVulnerabilityProjectIdIn(projectIds);

        long openIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatus(projectIds, IncidentStatus.OPEN);

        long resolvedIncidents = incidentRepository.countByVulnerabilityProjectIdInAndStatus(projectIds, IncidentStatus.RESOLVED);


        double riskScore =
                calculateRiskScore(
                        critical,
                        high,
                        medium
                );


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
}