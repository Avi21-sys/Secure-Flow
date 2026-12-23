package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingResponse;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatus;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mockStatic;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class DashboardServiceImplIncidentAgingTest {

    @Autowired
    private DashboardService dashboardService;

    @Autowired
    private TestJwtUtil jwtUtil;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private OrganizationRepository organizationRepository;

    @Autowired
    private OrganizationMembershipRepository orgMembershipRepository;

    @Autowired
    private ProjectRepository projectRepository;

    @Autowired
    private ProjectMembershipRepository projectMembershipRepository;

    @Autowired
    private VulnerabilityRespository vulnerabilityRepository;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private EntityManager entityManager;

    @Autowired
    private OrganizationMembershipService organizationMembershipService;

    @Autowired
    private ProjectMembershipService projectMembershipService;

    private User userA;
    private User userB;
    private User adminUser;
    private User developerUser;
    private User userNoProject;
    private Organization orgA;
    private Organization orgB;
    private Project projectA;
    private Project projectB;
    private Vulnerability vulnA;
    private Vulnerability vulnB;

    @BeforeEach
    void setUp() {
        // Clean up
        incidentRepository.deleteAll();
        vulnerabilityRepository.deleteAll();
        projectMembershipRepository.deleteAll();
        projectRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        // Create users
        userA = User.builder()
                .name("User A")
                .email("userA@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        userA = userRepository.save(userA);

        userB = User.builder()
                .name("User B")
                .email("userB@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        userB = userRepository.save(userB);

        adminUser = User.builder()
                .name("Admin User")
                .email("admin@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        adminUser = userRepository.save(adminUser);

        // Create organizations
        orgA = Organization.builder()
                .name("Org A")
                .email("orga@test.com")
                .build();
        orgA = organizationRepository.save(orgA);

        orgB = Organization.builder()
                .name("Org B")
                .email("orgb@test.com")
                .build();
        orgB = organizationRepository.save(orgB);

        // Add memberships
        OrganizationMembership membershipA = OrganizationMembership.builder()
                .user(userA)
                .organization(orgA)
                .role(OrganizationRole.OWNER)
                .build();
        orgMembershipRepository.save(membershipA);

        OrganizationMembership membershipB = OrganizationMembership.builder()
                .user(userB)
                .organization(orgB)
                .role(OrganizationRole.OWNER)
                .build();
        orgMembershipRepository.save(membershipB);

        OrganizationMembership membershipAdminA = OrganizationMembership.builder()
                .user(adminUser)
                .organization(orgA)
                .role(OrganizationRole.ADMIN)
                .build();
        orgMembershipRepository.save(membershipAdminA);

        OrganizationMembership membershipAdminB = OrganizationMembership.builder()
                .user(adminUser)
                .organization(orgB)
                .role(OrganizationRole.ADMIN)
                .build();
        orgMembershipRepository.save(membershipAdminB);

        // Create projects
        projectA = Project.builder()
                .name("Project A")
                .description("Project A description")
                .applicationUrl("https://project-a.example.com")
                .organization(orgA)
                .build();
        projectA = projectRepository.save(projectA);

        projectB = Project.builder()
                .name("Project B")
                .description("Project B description")
                .applicationUrl("https://project-b.example.com")
                .organization(orgB)
                .build();
        projectB = projectRepository.save(projectB);

        // Add project memberships
        ProjectMembership pmA = ProjectMembership.builder()
                .user(userA)
                .project(projectA)
                .role(ProjectRole.OWNER)
                .build();
        projectMembershipRepository.save(pmA);

        ProjectMembership pmB = ProjectMembership.builder()
                .user(userB)
                .project(projectB)
                .role(ProjectRole.OWNER)
                .build();
        projectMembershipRepository.save(pmB);

        ProjectMembership pmAdminA = ProjectMembership.builder()
                .user(adminUser)
                .project(projectA)
                .role(ProjectRole.ADMIN)
                .build();
        projectMembershipRepository.save(pmAdminA);

        ProjectMembership pmAdminB = ProjectMembership.builder()
                .user(adminUser)
                .project(projectB)
                .role(ProjectRole.ADMIN)
                .build();
        projectMembershipRepository.save(pmAdminB);

        // Developer user (member of project A)
        developerUser = User.builder()
                .name("Developer User")
                .email("dev@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();
        developerUser = userRepository.save(developerUser);

        ProjectMembership pmDev = ProjectMembership.builder()
                .user(developerUser)
                .project(projectA)
                .role(ProjectRole.DEVELOPER)
                .build();
        projectMembershipRepository.save(pmDev);

        // User with no project memberships (ADMIN role so the role gate passes; isolation is by membership)
        userNoProject = User.builder()
                .name("No Project User")
                .email("noproject@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        userNoProject = userRepository.save(userNoProject);

        // Create vulnerabilities for incidents
        vulnA = Vulnerability.builder()
                .title("Vuln A")
                .description("Vuln A description")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .build();
        vulnA = vulnerabilityRepository.save(vulnA);

        vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Vuln B description")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);
    }

    // Helper to run test with mocked SecurityUtils current user
    private void withMockedCurrentUser(Long userId, Runnable testCode) {
        try (MockedStatic<SecurityUtils> securityUtilsMock = mockStatic(SecurityUtils.class)) {
            securityUtilsMock.when(SecurityUtils::getCurrentUserId).thenReturn(userId);
            testCode.run();
        }
    }

    // Helper to create incidents with specific createdAt
    private Incident createIncident(String title, IncidentSeverity severity, IncidentStatus status,
                                    Vulnerability vulnerability, LocalDateTime createdAt, LocalDateTime resolvedAt) {
        Incident incident = Incident.builder()
                .title(title)
                .description(title)
                .severity(severity)
                .status(status)
                .vulnerability(vulnerability)
                .createdAt(createdAt)
                .resolvedAt(resolvedAt)
                .build();
        return incidentRepository.save(incident);
    }

    // ===== Unit-like tests for aging bucket boundaries (using fixed reference time via test data) =====

    @Test
    void getIncidentAging_age0And7_goTo0To7Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Age 0 days (created today)
            createIncident("Incident Age 0", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, now, null);

            // Age 7 days (created 7 days ago at start of day)
            createIncident("Incident Age 7", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(7).atStartOfDay(), null);

            // Use date range that includes both
            LocalDate startDate = baseDate.minusDays(10);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedIncidents());
            assertEquals(2L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(0L, response.getAgingBuckets().get("8-30 days"));
        });
    }

    @Test
    void getIncidentAging_age8And30_goTo8To30Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Age 8 days
            createIncident("Incident Age 8", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(8).atStartOfDay(), null);

            // Age 30 days
            createIncident("Incident Age 30", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(30).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(35);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedIncidents());
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(2L, response.getAgingBuckets().get("8-30 days"));
            assertEquals(0L, response.getAgingBuckets().get("31-60 days"));
        });
    }

    @Test
    void getIncidentAging_age31And60_goTo31To60Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createIncident("Incident Age 31", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(31).atStartOfDay(), null);
            createIncident("Incident Age 60", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(60).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(65);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedIncidents());
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(0L, response.getAgingBuckets().get("8-30 days"));
            assertEquals(2L, response.getAgingBuckets().get("31-60 days"));
            assertEquals(0L, response.getAgingBuckets().get("61-90 days"));
        });
    }

    @Test
    void getIncidentAging_age61And90_goTo61To90Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createIncident("Incident Age 61", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(61).atStartOfDay(), null);
            createIncident("Incident Age 90", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(90).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(95);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedIncidents());
            assertEquals(0L, response.getAgingBuckets().get("31-60 days"));
            assertEquals(2L, response.getAgingBuckets().get("61-90 days"));
            assertEquals(0L, response.getAgingBuckets().get("over-90-days"));
        });
    }

    @Test
    void getIncidentAging_age91AndAbove_goToOver90Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createIncident("Incident Age 91", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(91).atStartOfDay(), null);
            createIncident("Incident Age 120", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(120).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(125);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedIncidents());
            assertEquals(0L, response.getAgingBuckets().get("61-90 days"));
            assertEquals(2L, response.getAgingBuckets().get("over-90-days"));
        });
    }

    @Test
    void getIncidentAging_futureCreatedAt_clampedToZero() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Future timestamp (tomorrow)
            createIncident("Incident Future", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, now.plusDays(1), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate.plusDays(5);

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(1L, response.getTotalUnresolvedIncidents());
            assertEquals(1L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(0L, response.getOldestUnresolvedAgeDays());
        });
    }

    @Test
    void getIncidentAging_multipleIncidents_differentAges() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // One in each bucket
            createIncident("Incident 0", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.atStartOfDay(), null); // 0
            createIncident("Incident 7", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(7).atStartOfDay(), null); // 7
            createIncident("Incident 8", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(8).atStartOfDay(), null); // 8
            createIncident("Incident 30", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(30).atStartOfDay(), null); // 30
            createIncident("Incident 31", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(31).atStartOfDay(), null); // 31
            createIncident("Incident 60", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(60).atStartOfDay(), null); // 60
            createIncident("Incident 61", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(61).atStartOfDay(), null); // 61
            createIncident("Incident 90", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(90).atStartOfDay(), null); // 90
            createIncident("Incident 91", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(91).atStartOfDay(), null); // 91
            createIncident("Incident 100", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.minusDays(100).atStartOfDay(), null); // 100

            LocalDate startDate = baseDate.minusDays(105);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(10L, response.getTotalUnresolvedIncidents());
            assertEquals(2L, response.getAgingBuckets().get("0-7 days"));     // 0, 7
            assertEquals(2L, response.getAgingBuckets().get("8-30 days"));    // 8, 30
            assertEquals(2L, response.getAgingBuckets().get("31-60 days"));   // 31, 60
            assertEquals(2L, response.getAgingBuckets().get("61-90 days"));   // 61, 90
            assertEquals(2L, response.getAgingBuckets().get("over-90-days")); // 91, 100
        });
    }

    @Test
    void getIncidentAging_correctOldestUnresolvedAge() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createIncident("Incident New", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null); // 0 days
            createIncident("Incident Old", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(50).atStartOfDay(), null); // 50 days
            createIncident("Incident Oldest", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(100).atStartOfDay(), null); // 100 days

            LocalDate startDate = baseDate.minusDays(105);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(100L, response.getOldestUnresolvedAgeDays());
        });
    }

    @Test
    void getIncidentAging_correctAverageUnresolvedAgeRoundedToTwoDecimals() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Ages: 0, 10, 20 -> average = 10.0
            createIncident("Incident 0", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);
            createIncident("Incident 10", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(10).atStartOfDay(), null);
            createIncident("Incident 20", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.minusDays(20).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(25);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(10.00, response.getAverageUnresolvedAgeDays(), 0.001);
        });
    }

    @Test
    void getIncidentAging_allSeverityCategories_correctBucketCounts() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Create one of each severity in the 0-7 bucket
            createIncident("Critical", IncidentSeverity.P1_CRITICAL, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);
            createIncident("High", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);
            createIncident("Medium", IncidentSeverity.P3_MEDIUM, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);
            createIncident("Low", IncidentSeverity.P4_LOW, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(4L, response.getTotalUnresolvedIncidents());
            assertEquals(4L, response.getAgingBuckets().get("0-7 days"));

            // Check severity-specific buckets
            Map<String, Long> criticalBuckets = response.getAgingBucketsBySeverity().get("CRITICAL");
            Map<String, Long> highBuckets = response.getAgingBucketsBySeverity().get("HIGH");
            Map<String, Long> mediumBuckets = response.getAgingBucketsBySeverity().get("MEDIUM");
            Map<String, Long> lowBuckets = response.getAgingBucketsBySeverity().get("LOW");

            assertNotNull(criticalBuckets);
            assertNotNull(highBuckets);
            assertNotNull(mediumBuckets);
            assertNotNull(lowBuckets);

            assertEquals(1L, criticalBuckets.get("0-7 days"));
            assertEquals(1L, highBuckets.get("0-7 days"));
            assertEquals(1L, mediumBuckets.get("0-7 days"));
            assertEquals(1L, lowBuckets.get("0-7 days"));

            // Other buckets should be 0
            assertEquals(0L, criticalBuckets.get("8-30 days"));
            assertEquals(0L, highBuckets.get("8-30 days"));
            assertEquals(0L, mediumBuckets.get("8-30 days"));
            assertEquals(0L, lowBuckets.get("8-30 days"));
        });
    }

    @Test
    void getIncidentAging_emptyIncidentList_returnsZeroResponse() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDate baseDate = LocalDate.now();

            LocalDate startDate = baseDate.minusDays(30);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(0L, response.getTotalUnresolvedIncidents());
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(0L, response.getAgingBuckets().get("8-30 days"));
            assertEquals(0L, response.getAgingBuckets().get("31-60 days"));
            assertEquals(0L, response.getAgingBuckets().get("61-90 days"));
            assertEquals(0L, response.getAgingBuckets().get("over-90-days"));
            assertEquals(0L, response.getOldestUnresolvedAgeDays());
            assertEquals(0.0, response.getAverageUnresolvedAgeDays());
        });
    }

    @Test
    void getIncidentAging_allIncidentsResolvedOrClosed_returnsZeroCounts() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Create RESOLVED and CLOSED incidents (should be excluded)
            createIncident("Resolved", IncidentSeverity.P2_HIGH, IncidentStatus.RESOLVED,
                    vulnA, baseDate.atStartOfDay(), now);
            createIncident("Closed", IncidentSeverity.P2_HIGH, IncidentStatus.CLOSED,
                    vulnA, baseDate.atStartOfDay(), now);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(0L, response.getTotalUnresolvedIncidents());
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
        });
    }

    @Test
    void getIncidentAging_resolvedIncidentReopened_usesOriginalCreatedAt() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Incident created 50 days ago, resolved 10 days ago, then reopened (status back to OPEN)
            // resolvedAt is NOT cleared on reopen per lifecycle behavior
            LocalDateTime createdAt = baseDate.minusDays(50).atStartOfDay();
            LocalDateTime resolvedAt = baseDate.minusDays(10).atStartOfDay();

            createIncident("Reopened Incident", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, createdAt, resolvedAt); // status OPEN, but resolvedAt is set

            LocalDate startDate = baseDate.minusDays(55);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            // Should use original createdAt (50 days), not resolvedAt
            assertEquals(1L, response.getTotalUnresolvedIncidents());
            assertEquals(1L, response.getAgingBuckets().get("31-60 days"));
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(50L, response.getOldestUnresolvedAgeDays());
        });
    }

    @Test
    void getIncidentAging_investigatingAndMitigated_included() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createIncident("Investigating", IncidentSeverity.P2_HIGH, IncidentStatus.INVESTIGATING,
                    vulnA, baseDate.atStartOfDay(), null);
            createIncident("Mitigated", IncidentSeverity.P2_HIGH, IncidentStatus.MITIGATED,
                    vulnA, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedIncidents());
            assertEquals(2L, response.getAgingBuckets().get("0-7 days"));
        });
    }

    // ===== Project-level isolation tests =====

    @Test
    void getIncidentAging_userSeesOnlyOwnProjectIncidents() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Incident in userA's project (projectA)
            createIncident("Incident A", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);

            // Incident in userB's project (projectB) - userA should NOT see this
            createIncident("Incident B", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnB, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            // User A should see only Project A incident
            assertEquals(1L, response.getTotalUnresolvedIncidents());
        });

        withMockedCurrentUser(userB.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getIncidentAging(startDate, endDate);

            // User B should see only Project B incident
            assertEquals(1L, response.getTotalUnresolvedIncidents());
        });
    }

    // ===== Organization-level aging tests =====

    @Test
    void getOrganizationIncidentAging_memberSeesAllOrgProjects() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Create project C in orgA (userA is member of orgA but not projectC)
            Project projectC = Project.builder()
                    .name("Project C")
                    .description("Project C in Org A")
                    .applicationUrl("https://project-c.example.com")
                    .organization(orgA)
                    .build();
            projectC = projectRepository.save(projectC);

            Vulnerability vulnC = Vulnerability.builder()
                    .title("Vuln C")
                    .description("Vuln C description")
                    .severity(Severity.HIGH)
                    .status(VulnerabilityStatus.OPEN)
                    .project(projectC)
                    .build();
            vulnC = vulnerabilityRepository.save(vulnC);

            // Incident in projectA (userA is member)
            createIncident("Incident A", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);

            // Incident in projectC (userA is NOT a project member, but IS org member)
            createIncident("Incident C", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnC, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            IncidentAgingResponse response = dashboardService.getOrganizationIncidentAging(orgA.getId(), startDate, endDate);

            // Should see both incidents because userA is org member
            assertEquals(2L, response.getTotalUnresolvedIncidents());
            assertEquals(2L, response.getAgingBuckets().get("0-7 days"));
        });
    }

    @Test
    void getOrganizationIncidentAging_crossOrgExcluded() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Incident in orgA
            createIncident("Incident A", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, baseDate.atStartOfDay(), null);

            // Incident in orgB
            createIncident("Incident B", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnB, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            // UserA queries orgA - should only see orgA data
            IncidentAgingResponse responseOrgA = dashboardService.getOrganizationIncidentAging(orgA.getId(), startDate, endDate);
            assertEquals(1L, responseOrgA.getTotalUnresolvedIncidents());

            // UserA queries orgB - should fail (not a member)
            assertThrows(com.secureflow.secureflow_backend.common.exception.ForbiddenException.class,
                    () -> dashboardService.getOrganizationIncidentAging(orgB.getId(), startDate, endDate));
        });
    }

    @Test
    void getOrganizationIncidentAging_emptyOrg_returnsZeroResponse() {
        withMockedCurrentUser(userA.getId(), () -> {
            // Create empty organization
            Organization emptyOrg = Organization.builder()
                    .name("Empty Org")
                    .email("empty@test.com")
                    .build();
            emptyOrg = organizationRepository.save(emptyOrg);

            OrganizationMembership membership = OrganizationMembership.builder()
                    .user(userA)
                    .organization(emptyOrg)
                    .role(OrganizationRole.MEMBER)
                    .build();
            orgMembershipRepository.save(membership);

            LocalDate startDate = LocalDate.now().minusDays(30);
            LocalDate endDate = LocalDate.now();

            IncidentAgingResponse response = dashboardService.getOrganizationIncidentAging(emptyOrg.getId(), startDate, endDate);

            assertEquals(0L, response.getTotalUnresolvedIncidents());
            assertEquals(0L, response.getOldestUnresolvedAgeDays());
            assertEquals(0.0, response.getAverageUnresolvedAgeDays());
        });
    }

    @Test
    void getOrganizationIncidentAging_dateFilteringWorks() {
        withMockedCurrentUser(userA.getId(), () -> {
            // Incident in January
            createIncident("Incident Jan", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, LocalDateTime.of(2026, 1, 15, 10, 0), null);

            // Incident in February
            createIncident("Incident Feb", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN,
                    vulnA, LocalDateTime.of(2026, 2, 15, 10, 0), null);

            // Query only January
            IncidentAgingResponse response = dashboardService.getOrganizationIncidentAging(
                    orgA.getId(), LocalDate.of(2026, 1, 1), LocalDate.of(2026, 1, 31));

            assertEquals(1L, response.getTotalUnresolvedIncidents());
        });
    }

    @Test
    void getOrganizationIncidentAging_globalAdminNotMemberReturnsForbidden() {
        withMockedCurrentUser(userNoProject.getId(), () -> {
            LocalDate startDate = LocalDate.now().minusDays(30);
            LocalDate endDate = LocalDate.now();

            // userNoProject has ADMIN role but no org membership
            assertThrows(com.secureflow.secureflow_backend.common.exception.ForbiddenException.class,
                    () -> dashboardService.getOrganizationIncidentAging(orgA.getId(), startDate, endDate));
        });
    }
}