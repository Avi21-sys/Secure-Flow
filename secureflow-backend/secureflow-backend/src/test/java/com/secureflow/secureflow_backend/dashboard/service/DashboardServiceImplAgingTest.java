package com.secureflow.secureflow_backend.dashboard.service;

import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.dashboard.dto.VulnerabilityAgingResponse;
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
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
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
class DashboardServiceImplAgingTest {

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
    }

    // Helper to run test with mocked SecurityUtils current user
    private void withMockedCurrentUser(Long userId, Runnable testCode) {
        try (MockedStatic<SecurityUtils> securityUtilsMock = mockStatic(SecurityUtils.class)) {
            securityUtilsMock.when(SecurityUtils::getCurrentUserId).thenReturn(userId);
            testCode.run();
        }
    }

    // Helper to create vulnerabilities with specific createdAt
    private Vulnerability createVulnerability(String title, Severity severity, VulnerabilityStatus status,
                                              Project project, LocalDateTime createdAt, LocalDateTime resolvedAt) {
        Vulnerability vuln = Vulnerability.builder()
                .title(title)
                .description(title)
                .severity(severity)
                .status(status)
                .project(project)
                .createdAt(createdAt)
                .resolvedAt(resolvedAt)
                .build();
        return vulnerabilityRepository.save(vuln);
    }

    // ===== Unit-like tests for aging bucket boundaries (using fixed reference time via test data) =====

    @Test
    void getVulnerabilityAging_age0And7_goTo0To7Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Age 0 days (created today)
            createVulnerability("Vuln Age 0", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, now, null);

            // Age 7 days (created 7 days ago at start of day)
            createVulnerability("Vuln Age 7", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(7).atStartOfDay(), null);

            // Use date range that includes both
            LocalDate startDate = baseDate.minusDays(10);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(2L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(0L, response.getAgingBuckets().get("8-30 days"));
        });
    }

    @Test
    void getVulnerabilityAging_age8And30_goTo8To30Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Age 8 days
            createVulnerability("Vuln Age 8", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(8).atStartOfDay(), null);

            // Age 30 days
            createVulnerability("Vuln Age 30", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(30).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(35);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(2L, response.getAgingBuckets().get("8-30 days"));
            assertEquals(0L, response.getAgingBuckets().get("31-60 days"));
        });
    }

    @Test
    void getVulnerabilityAging_age31And60_goTo31To60Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createVulnerability("Vuln Age 31", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(31).atStartOfDay(), null);
            createVulnerability("Vuln Age 60", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(60).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(65);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(0L, response.getAgingBuckets().get("8-30 days"));
            assertEquals(2L, response.getAgingBuckets().get("31-60 days"));
            assertEquals(0L, response.getAgingBuckets().get("61-90 days"));
        });
    }

    @Test
    void getVulnerabilityAging_age61And90_goTo61To90Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createVulnerability("Vuln Age 61", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(61).atStartOfDay(), null);
            createVulnerability("Vuln Age 90", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(90).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(95);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(0L, response.getAgingBuckets().get("31-60 days"));
            assertEquals(2L, response.getAgingBuckets().get("61-90 days"));
            assertEquals(0L, response.getAgingBuckets().get("over-90-days"));
        });
    }

    @Test
    void getVulnerabilityAging_age91AndAbove_goToOver90Bucket() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createVulnerability("Vuln Age 91", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(91).atStartOfDay(), null);
            createVulnerability("Vuln Age 120", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(120).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(125);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(2L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(0L, response.getAgingBuckets().get("61-90 days"));
            assertEquals(2L, response.getAgingBuckets().get("over-90-days"));
        });
    }

    @Test
    void getVulnerabilityAging_futureCreatedAt_clampedToZero() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Future timestamp (tomorrow)
            createVulnerability("Vuln Future", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, now.plusDays(1), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate.plusDays(5);

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(1L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(1L, response.getAgingBuckets().get("0-7 days"));
            assertEquals(0L, response.getOldestUnresolvedAgeDays());
        });
    }

    @Test
    void getVulnerabilityAging_multipleVulnerabilities_differentAges() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // One in each bucket
            createVulnerability("Vuln 0", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.atStartOfDay(), null); // 0
            createVulnerability("Vuln 7", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(7).atStartOfDay(), null); // 7
            createVulnerability("Vuln 8", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(8).atStartOfDay(), null); // 8
            createVulnerability("Vuln 30", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(30).atStartOfDay(), null); // 30
            createVulnerability("Vuln 31", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(31).atStartOfDay(), null); // 31
            createVulnerability("Vuln 60", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(60).atStartOfDay(), null); // 60
            createVulnerability("Vuln 61", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(61).atStartOfDay(), null); // 61
            createVulnerability("Vuln 90", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(90).atStartOfDay(), null); // 90
            createVulnerability("Vuln 91", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(91).atStartOfDay(), null); // 91
            createVulnerability("Vuln 100", Severity.HIGH, VulnerabilityStatus.OPEN, projectA, baseDate.minusDays(100).atStartOfDay(), null); // 100

            LocalDate startDate = baseDate.minusDays(105);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(10L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(2L, response.getAgingBuckets().get("0-7 days"));     // 0, 7
            assertEquals(2L, response.getAgingBuckets().get("8-30 days"));    // 8, 30
            assertEquals(2L, response.getAgingBuckets().get("31-60 days"));   // 31, 60
            assertEquals(2L, response.getAgingBuckets().get("61-90 days"));   // 61, 90
            assertEquals(2L, response.getAgingBuckets().get("over-90-days")); // 91, 100
        });
    }

    @Test
    void getVulnerabilityAging_correctOldestUnresolvedAge() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            createVulnerability("Vuln New", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null); // 0 days
            createVulnerability("Vuln Old", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(50).atStartOfDay(), null); // 50 days
            createVulnerability("Vuln Oldest", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(100).atStartOfDay(), null); // 100 days

            LocalDate startDate = baseDate.minusDays(105);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(100L, response.getOldestUnresolvedAgeDays());
        });
    }

    @Test
    void getVulnerabilityAging_correctAverageUnresolvedAgeRoundedToTwoDecimals() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Ages: 0, 10, 20 -> average = 10.0
            createVulnerability("Vuln 0", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);
            createVulnerability("Vuln 10", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(10).atStartOfDay(), null);
            createVulnerability("Vuln 20", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.minusDays(20).atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(25);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(10.00, response.getAverageUnresolvedAgeDays(), 0.001);
        });
    }

    @Test
    void getVulnerabilityAging_allSeverityCategories_correctBucketCounts() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Create one of each severity in the 0-7 bucket
            createVulnerability("Critical", Severity.CRITICAL, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);
            createVulnerability("High", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);
            createVulnerability("Medium", Severity.MEDIUM, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);
            createVulnerability("Low", Severity.LOW, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(4L, response.getTotalUnresolvedVulnerabilities());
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
    void getVulnerabilityAging_emptyVulnerabilityList_returnsZeroResponse() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDate baseDate = LocalDate.now();

            LocalDate startDate = baseDate.minusDays(30);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(0L, response.getTotalUnresolvedVulnerabilities());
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
    void getVulnerabilityAging_allVulnerabilitiesResolvedOrClosed_returnsZeroCounts() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Create RESOLVED and CLOSED vulnerabilities (should be excluded)
            createVulnerability("Resolved", Severity.HIGH, VulnerabilityStatus.RESOLVED,
                    projectA, baseDate.atStartOfDay(), now);
            createVulnerability("Closed", Severity.HIGH, VulnerabilityStatus.CLOSED,
                    projectA, baseDate.atStartOfDay(), now);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            assertEquals(0L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(0L, response.getAgingBuckets().get("0-7 days"));
        });
    }

    // ===== Project-level isolation tests =====

    @Test
    void getVulnerabilityAging_userSeesOnlyOwnProjectVulnerabilities() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Vulnerability in userA's project (projectA)
            createVulnerability("Vuln A", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);

            // Vulnerability in userB's project (projectB) - userA should NOT see this
            createVulnerability("Vuln B", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectB, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            // User A should see only Project A vulnerability
            assertEquals(1L, response.getTotalUnresolvedVulnerabilities());
        });

        withMockedCurrentUser(userB.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getVulnerabilityAging(startDate, endDate);

            // User B should see only Project B vulnerability
            assertEquals(1L, response.getTotalUnresolvedVulnerabilities());
        });
    }

    // ===== Organization-level aging tests =====

    @Test
    void getOrganizationVulnerabilityAging_memberSeesAllOrgProjects() {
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

            // Vulnerabilities in projectA (userA is member)
            createVulnerability("Vuln A", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);

            // Vulnerabilities in projectC (userA is NOT a project member, but IS org member)
            createVulnerability("Vuln C", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectC, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            VulnerabilityAgingResponse response = dashboardService.getOrganizationVulnerabilityAging(orgA.getId(), startDate, endDate);

            // Should see both vulnerabilities because userA is org member
            assertEquals(2L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(2L, response.getAgingBuckets().get("0-7 days"));
        });
    }

    @Test
    void getOrganizationVulnerabilityAging_crossOrgExcluded() {
        withMockedCurrentUser(userA.getId(), () -> {
            LocalDateTime now = LocalDateTime.now();
            LocalDate baseDate = now.toLocalDate();

            // Vulnerability in orgA
            createVulnerability("Vuln A", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, baseDate.atStartOfDay(), null);

            // Vulnerability in orgB
            createVulnerability("Vuln B", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectB, baseDate.atStartOfDay(), null);

            LocalDate startDate = baseDate.minusDays(5);
            LocalDate endDate = baseDate;

            // UserA queries orgA - should only see orgA data
            VulnerabilityAgingResponse responseOrgA = dashboardService.getOrganizationVulnerabilityAging(orgA.getId(), startDate, endDate);
            assertEquals(1L, responseOrgA.getTotalUnresolvedVulnerabilities());

            // UserA queries orgB - should fail (not a member)
            assertThrows(com.secureflow.secureflow_backend.common.exception.ForbiddenException.class,
                    () -> dashboardService.getOrganizationVulnerabilityAging(orgB.getId(), startDate, endDate));
        });
    }

    @Test
    void getOrganizationVulnerabilityAging_emptyOrg_returnsZeroResponse() {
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

            VulnerabilityAgingResponse response = dashboardService.getOrganizationVulnerabilityAging(emptyOrg.getId(), startDate, endDate);

            assertEquals(0L, response.getTotalUnresolvedVulnerabilities());
            assertEquals(0L, response.getOldestUnresolvedAgeDays());
            assertEquals(0.0, response.getAverageUnresolvedAgeDays());
        });
    }

    @Test
    void getOrganizationVulnerabilityAging_dateFilteringWorks() {
        withMockedCurrentUser(userA.getId(), () -> {
            // Vulnerability in January
            createVulnerability("Vuln Jan", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, LocalDateTime.of(2026, 1, 15, 10, 0), null);

            // Vulnerability in February
            createVulnerability("Vuln Feb", Severity.HIGH, VulnerabilityStatus.OPEN,
                    projectA, LocalDateTime.of(2026, 2, 15, 10, 0), null);

            // Query only January
            VulnerabilityAgingResponse response = dashboardService.getOrganizationVulnerabilityAging(
                    orgA.getId(), LocalDate.of(2026, 1, 1), LocalDate.of(2026, 1, 31));

            assertEquals(1L, response.getTotalUnresolvedVulnerabilities());
        });
    }
}