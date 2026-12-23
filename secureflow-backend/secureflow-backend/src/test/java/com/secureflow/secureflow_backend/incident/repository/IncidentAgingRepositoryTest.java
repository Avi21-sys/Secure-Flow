package com.secureflow.secureflow_backend.incident.repository;

import com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingProjectionDto;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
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
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatus;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class IncidentAgingRepositoryTest {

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
        vulnerabilityRepository.deleteAll();
        projectRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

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
                .vulnerability(vulnerability)
                .createdAt(createdAt)
                .build();
        return incidentRepository.save(incident);
    }

    // ===== Status filtering tests =====

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_openIncluded() {
        LocalDateTime now = LocalDateTime.now();
        createIncident("Open Incident", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);

        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P2_HIGH, results.get(0).getSeverity());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_investigatingIncluded() {
        LocalDateTime now = LocalDateTime.now();
        createIncident("Investigating Incident", IncidentSeverity.P3_MEDIUM, IncidentStatus.INVESTIGATING, now);

        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P3_MEDIUM, results.get(0).getSeverity());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_mitigatedIncluded() {
        LocalDateTime now = LocalDateTime.now();
        createIncident("Mitigated Incident", IncidentSeverity.P3_MEDIUM, IncidentStatus.MITIGATED, now);

        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P3_MEDIUM, results.get(0).getSeverity());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_resolvedExcluded() {
        LocalDateTime now = LocalDateTime.now();
        createIncident("Resolved Incident", IncidentSeverity.P2_HIGH, IncidentStatus.RESOLVED, now);

        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertTrue(results.isEmpty(), "RESOLVED incidents should be excluded");
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_closedExcluded() {
        LocalDateTime now = LocalDateTime.now();
        createIncident("Closed Incident", IncidentSeverity.P2_HIGH, IncidentStatus.CLOSED, now);

        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertTrue(results.isEmpty(), "CLOSED incidents should be excluded");
    }

    // ===== Project scoping tests =====

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_projectScopingWorks() {
        LocalDateTime now = LocalDateTime.now();

        // Create second project
        Project project2 = Project.builder()
                .name("Test Project 2")
                .description("Test Project 2")
                .applicationUrl("https://test2.example.com")
                .organization(org)
                .build();
        project2 = projectRepository.save(project2);

        Vulnerability vulnerability2 = Vulnerability.builder()
                .title("Test Vulnerability 2")
                .description("Test Vulnerability 2")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(project2)
                .build();
        vulnerability2 = vulnerabilityRepository.save(vulnerability2);

        // Incident in project 1
        createIncident("Incident Project 1", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);

        // Incident in project 2
        Incident incident2 = Incident.builder()
                .title("Incident Project 2")
                .description("Incident Project 2")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnerability2)
                .createdAt(now)
                .build();
        incidentRepository.save(incident2);

        // Query only project 1
        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P2_HIGH, results.get(0).getSeverity());

        // Query both projects
        List<IncidentAgingProjectionDto> resultsBoth = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId(), project2.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertEquals(2, resultsBoth.size());
    }

    // ===== Date range filtering tests =====

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_dateRangeFilteringWorks() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);

        // Incident in date range
        createIncident("Incident In Range", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, base);

        // Incident before range
        createIncident("Incident Before", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, base.minusDays(10));

        // Incident after range
        createIncident("Incident After", IncidentSeverity.P4_LOW, IncidentStatus.OPEN, base.plusDays(10));

        // Query range: base to base+1 day
        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        base,
                        base.plusDays(1)
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P2_HIGH, results.get(0).getSeverity());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_startBoundaryInclusive() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);

        // Incident exactly at start boundary
        createIncident("Incident At Start", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, base);

        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        base,
                        base.plusDays(1)
                );

        assertEquals(1, results.size());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_endBoundaryExclusive() {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0);
        LocalDateTime endDate = base.plusDays(1); // Jan 16 10:00

        // Incident exactly at end boundary (should be excluded - endDate is exclusive)
        createIncident("Incident At End", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, endDate);

        // Incident just before end boundary (should be included)
        createIncident("Incident Before End", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, endDate.minusMinutes(1));

        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        base,
                        endDate
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P3_MEDIUM, results.get(0).getSeverity());
    }

    // ===== Null date parameters tests =====

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_nullDatesReturnsAll() {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime oldDate = now.minusDays(100);

        createIncident("Recent", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);
        createIncident("Old", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, oldDate);

        // Pass null for both dates
        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        null,
                        null
                );

        assertEquals(2, results.size());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_onlyStartDate() {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime oldDate = now.minusDays(100);

        createIncident("Recent", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);
        createIncident("Old", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, oldDate);

        // Pass only start date
        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(50),
                        null
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P2_HIGH, results.get(0).getSeverity());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_onlyEndDate() {
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime oldDate = now.minusDays(100);

        createIncident("Recent", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);
        createIncident("Old", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN, oldDate);

        // Pass only end date
        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(project.getId()),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        null,
                        now.minusDays(50)
                );

        assertEquals(1, results.size());
        assertEquals(IncidentSeverity.P3_MEDIUM, results.get(0).getSeverity());
    }

    // ===== Empty project ID handling =====

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_emptyProjectIds_returnsEmptyList() {
        LocalDateTime now = LocalDateTime.now();
        createIncident("Incident", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);

        // Empty project IDs list
        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        List.of(),
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertTrue(results.isEmpty());
    }

    @Test
    void findUnresolvedSeverityByProjectIdsInAndDateRange_nullProjectIds_returnsEmptyList() {
        LocalDateTime now = LocalDateTime.now();
        createIncident("Incident", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, now);

        // Null project IDs
        List<IncidentAgingProjectionDto> results = incidentRepository
                .findUnresolvedSeverityByProjectIdsInAndDateRange(
                        null,
                        List.of(IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
                        now.minusDays(1),
                        now.plusDays(1)
                );

        assertTrue(results.isEmpty());
    }
}