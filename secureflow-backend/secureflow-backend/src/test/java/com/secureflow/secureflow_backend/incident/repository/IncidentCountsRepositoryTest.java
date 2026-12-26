package com.secureflow.secureflow_backend.incident.repository;

import com.secureflow.secureflow_backend.dashboard.dto.IncidentCountsProjectionDto;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatus;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class IncidentCountsRepositoryTest {

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private OrganizationRepository organizationRepository;

    @Autowired
    private OrganizationMembershipRepository orgMembershipRepository;

    @Autowired
    private ProjectRepository projectRepository;

    @Autowired
    private VulnerabilityRespository vulnerabilityRepository;

    private User user;
    private Organization org;
    private Project project;
    private Vulnerability vulnerability;

    @BeforeEach
    void setUp() {
        incidentRepository.deleteAll();
        projectRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        // Truncate to microsecond precision to avoid H2 timestamp(6) truncation
        // ambiguity in boundary comparisons (createdAt >= :startDate).
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);

        user = User.builder()
                .name("Test User")
                .email("test@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        user = userRepository.save(user);

        org = Organization.builder()
                .name("Test Org")
                .email("org@test.com")
                .build();
        org = organizationRepository.save(org);

        OrganizationMembership membership = OrganizationMembership.builder()
                .user(user)
                .organization(org)
                .role(OrganizationRole.OWNER)
                .build();
        orgMembershipRepository.save(membership);

        project = Project.builder()
                .name("Test Project")
                .description("Test Project")
                .applicationUrl("https://test.example.com")
                .organization(org)
                .build();
        project = projectRepository.save(project);

        vulnerability = Vulnerability.builder()
                .title("Test Vulnerability")
                .description("Test Vulnerability")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(project)
                .createdAt(now)
                .build();
        vulnerability = vulnerabilityRepository.save(vulnerability);
    }

    private Incident createIncident(String title, IncidentSeverity severity, IncidentStatus status,
                                    LocalDateTime createdAt) {
        Incident incident = Incident.builder()
                .title(title)
                .description(title)
                .severity(severity)
                .status(status)
                .createdAt(createdAt)
                .build();
        incident.setVulnerability(vulnerability);
        return incidentRepository.save(incident);
    }

    // ===== Empty result tests =====

    @Test
    void countByProjectIdsAllTime_emptyProjectIds_returnsZeroCounts() {
        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAllTime(
                List.of(), IncidentStatus.OPEN, IncidentStatus.RESOLVED
        );

        assertEquals(Long.valueOf(0), result.getTotalIncidents());
        assertEquals(Long.valueOf(0), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }

    @Test
    void countByProjectIdsAndDateRange_emptyProjectIds_returnsZeroCounts() {
        // Truncate to microsecond precision to avoid H2 timestamp(6) truncation
        // ambiguity in boundary comparisons.
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);

        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndDateRange(
                List.of(), IncidentStatus.OPEN, IncidentStatus.RESOLVED,
                now, now.plusDays(1)
        );

        assertEquals(Long.valueOf(0), result.getTotalIncidents());
        assertEquals(Long.valueOf(0), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }

    @Test
    void countByProjectIdsAndDateRange_nullProjectIds_returnsZeroCounts() {
        // Truncate to microsecond precision to avoid H2 timestamp(6) truncation
        // ambiguity in boundary comparisons.
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);

        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndDateRange(
                null, IncidentStatus.OPEN, IncidentStatus.RESOLVED,
                now, now.plusDays(1)
        );

        assertEquals(Long.valueOf(0), result.getTotalIncidents());
        assertEquals(Long.valueOf(0), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }

    // ===== Multiple incidents across statuses =====

    @Test
    void countByProjectIdsAllTime_multipleIncidents_allStatuses() {
        // Truncate to microsecond precision for consistent timestamp behavior.
        // Even though countByVulnerabilityProjectIdInAllTime has no date filter, using consistent
        // precision avoids any unexpected side effects.
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);

        createIncident("Open Incident", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);
        createIncident("Investigating Incident", IncidentSeverity.P3_MEDIUM, IncidentStatus.INVESTIGATING, now);
        createIncident("Mitigated Incident", IncidentSeverity.P3_MEDIUM, IncidentStatus.MITIGATED, now);
        createIncident("Resolved Incident", IncidentSeverity.P2_HIGH, IncidentStatus.RESOLVED, now);
        createIncident("Closed Incident", IncidentSeverity.P4_LOW, IncidentStatus.CLOSED, now);

        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAllTime(
                List.of(project.getId()), IncidentStatus.OPEN, IncidentStatus.RESOLVED
        );

        assertEquals(Long.valueOf(5), result.getTotalIncidents());
        assertEquals(Long.valueOf(1), result.getOpenIncidents());
        assertEquals(Long.valueOf(1), result.getResolvedIncidents());
    }

    @Test
    void countByProjectIdsAndDateRange_multipleIncidents_allStatuses() {
        // Truncate to microsecond precision to avoid H2 timestamp(6) truncation
        // ambiguity in boundary comparisons (createdAt >= :startDate).
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);

        createIncident("Open Incident", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);
        createIncident("Investigating Incident", IncidentSeverity.P3_MEDIUM, IncidentStatus.INVESTIGATING, now);
        createIncident("Mitigated Incident", IncidentSeverity.P3_MEDIUM, IncidentStatus.MITIGATED, now);
        createIncident("Resolved Incident", IncidentSeverity.P2_HIGH, IncidentStatus.RESOLVED, now);
        createIncident("Closed Incident", IncidentSeverity.P4_LOW, IncidentStatus.CLOSED, now);

        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndDateRange(
                List.of(project.getId()), IncidentStatus.OPEN, IncidentStatus.RESOLVED,
                now, now.plusDays(1)
        );

        assertEquals(Long.valueOf(5), result.getTotalIncidents());
        assertEquals(Long.valueOf(1), result.getOpenIncidents());
        assertEquals(Long.valueOf(1), result.getResolvedIncidents());
    }

    // ===== Project isolation =====

    @Test
    void countByProjectIdsAllTime_projectIsolation_incidentsOutsideListNotCounted() {
        // Truncate to microsecond precision for consistent timestamp behavior.
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);

        // Create second project
        Project project2 = Project.builder()
                .name("Test Project 2")
                .description("Test Project 2")
                .applicationUrl("https://test2.example.com")
                .organization(org)
                .build();
        project2 = projectRepository.save(project2);

        // Create a vulnerability for project 2 (separate from the setUp vulnerability linked to project)
        Vulnerability vulnProject2 = Vulnerability.builder()
                .title("Vuln Project 2")
                .description("Vuln Project 2")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(project2)
                .createdAt(now)
                .build();
        vulnerabilityRepository.save(vulnProject2);

        // Incident in project 1 - use reflection to set vulnerability linked to project
        Incident incidentProject1 = Incident.builder()
                .title("Incident Project 1")
                .description("Incident Project 1")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .createdAt(now)
                .build();
        incidentProject1.setVulnerability(vulnerability); // linked to project
        incidentRepository.save(incidentProject1);

        // Incident in project 2 - use the vulnerability linked to project2
        Incident incidentProject2 = Incident.builder()
                .title("Incident Project 2")
                .description("Incident Project 2")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.INVESTIGATING)
                .createdAt(now)
                .build();
        incidentProject2.setVulnerability(vulnProject2); // linked to project2
        incidentRepository.save(incidentProject2);

        // Query only project 1 - project 2 incident should not be counted
        // since incidentProject2 references vulnProject2 (linked to project2)
        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAllTime(
                List.of(project.getId()), IncidentStatus.OPEN, IncidentStatus.RESOLVED
        );

        assertEquals(Long.valueOf(1), result.getTotalIncidents());
        assertEquals(Long.valueOf(1), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }

    @Test
    void countByProjectIdsAndDateRange_projectIsolation_incidentsOutsideListNotCounted() {
        // Truncate to microsecond precision to avoid H2 timestamp(6) truncation
        // ambiguity in boundary comparisons (createdAt >= :startDate).
        LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);

        // Create second project
        Project project2 = Project.builder()
                .name("Test Project 2")
                .description("Test Project 2")
                .applicationUrl("https://test2.example.com")
                .organization(org)
                .build();
        project2 = projectRepository.save(project2);

        // Create a vulnerability for project 2 (separate from the setUp vulnerability linked to project)
        Vulnerability vulnProject2 = Vulnerability.builder()
                .title("Vuln Project 2")
                .description("Vuln Project 2")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(project2)
                .createdAt(now)
                .build();
        vulnerabilityRepository.save(vulnProject2);

        // Incident in project 1 - use vulnerability linked to project
        Incident incidentProject1 = Incident.builder()
                .title("Incident Project 1")
                .description("Incident Project 1")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .createdAt(now)
                .build();
        incidentProject1.setVulnerability(vulnerability); // linked to project
        incidentRepository.save(incidentProject1);

        // Incident in project 2 - use vulnerability linked to project2
        Incident incidentProject2 = Incident.builder()
                .title("Incident Project 2")
                .description("Incident Project 2")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.MITIGATED)
                .createdAt(now)
                .build();
        incidentProject2.setVulnerability(vulnProject2); // linked to project2
        incidentRepository.save(incidentProject2);

        // Query only project 1 - project 2 incident should not be counted
        // Since incidentProject2 references vulnProject2 (linked to project2), it won't be counted
        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndDateRange(
                List.of(project.getId()), IncidentStatus.OPEN, IncidentStatus.RESOLVED,
                now, now.plusDays(1)
        );

        assertEquals(Long.valueOf(1), result.getTotalIncidents());
        assertEquals(Long.valueOf(1), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }

    // ===== Date boundary tests =====

    @Test
    void countByProjectIdsAndDateRange_startDate_inclusive() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);

        // Incident exactly at start boundary must be included
        createIncident("Incident At Start", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, base);

        // Incident before start boundary must be excluded
        createIncident("Incident Before Start", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, base.minusDays(1));

        // No incident after startDate — we only test start-boundary inclusivity

        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndDateRange(
                List.of(project.getId()), IncidentStatus.OPEN, IncidentStatus.RESOLVED,
                base, base.plusDays(1)
        );

        // Only the incident at startDate should be included (1 total, 1 open)
        assertEquals(Long.valueOf(1), result.getTotalIncidents());
        assertEquals(Long.valueOf(1), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }

    @Test
    void countByProjectIdsAndDateRange_endDate_exclusive() {
        // Truncate to microsecond precision to avoid H2 timestamp(6) truncation
        // ambiguity in boundary comparisons (createdAt < :endDate).
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0).truncatedTo(ChronoUnit.MICROS);
        LocalDateTime endDate = base.plusDays(1); // Jan 16 10:00

        // Incident exactly at end boundary must be excluded (endDate is exclusive)
        createIncident("Incident At End", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, endDate.truncatedTo(ChronoUnit.MICROS));

        // Incident just before end boundary must be included
        createIncident("Incident Before End", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, endDate.minusMinutes(1).truncatedTo(ChronoUnit.MICROS));

        // Incident well before end boundary must be included
        createIncident("Incident Well Before", IncidentSeverity.P4_LOW, IncidentStatus.OPEN, base.plusHours(1).truncatedTo(ChronoUnit.MICROS));

        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndDateRange(
                List.of(project.getId()), IncidentStatus.OPEN, IncidentStatus.RESOLVED,
                base, endDate
        );

        // Only the incident before endDate should be included (2 total, both OPEN since that's the status of included incidents)
        assertEquals(Long.valueOf(2), result.getTotalIncidents());
        assertEquals(Long.valueOf(2), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }

    @Test
    void countByProjectIdsAndDateRange_dateRange_withinRange() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);
        // Place "in middle" one microsecond before the end boundary so it's included
        // (the JPQL uses createdAt < :endDate, and H2 uses TIMESTAMP(6)).
        LocalDateTime middleLessOne = base.plusDays(5).minus(1, ChronoUnit.MICROS);

        // Incident at start
        createIncident("At Start", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, base);
        // Incident just before middle (should be included since createdAt < middle)
        createIncident("In Middle", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, middleLessOne);
        // Incident after end
        createIncident("After End", IncidentSeverity.P4_LOW, IncidentStatus.OPEN, base.plusDays(10));

        IncidentCountsProjectionDto result = incidentRepository.countByVulnerabilityProjectIdInAndStatusAndDateRange(
                List.of(project.getId()), IncidentStatus.OPEN, IncidentStatus.RESOLVED,
                base, base.plusDays(5)
        );

        // Only incidents at start and just-before-middle should be included (2 total: 1 OPEN + 1 OPEN)
        assertEquals(Long.valueOf(2), result.getTotalIncidents());
        assertEquals(Long.valueOf(2), result.getOpenIncidents());
        assertEquals(Long.valueOf(0), result.getResolvedIncidents());
    }
}
