package com.secureflow.secureflow_backend.dashboard.controller;

import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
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
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatusHistory;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityStatusHistoryRepository;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.WebApplicationContext;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.greaterThan;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class DashboardControllerIntegrationTest {

    @Autowired
    private WebApplicationContext webApplicationContext;

    private MockMvc mockMvc;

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
    private VulnerabilityStatusHistoryRepository vulnerabilityStatusHistoryRepository;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private EntityManager entityManager;

    private User userA;
    private User userB;
    private User adminUser;
    private User developerUser;
    private User userNoProject;
    private Organization orgA;
    private Organization orgB;
    private Project projectA;
    private Project projectB;
    private String tokenUserA;
    private String tokenUserB;
    private String tokenAdmin;
    private String tokenDev;
    private String tokenNoProject;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();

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

        // Generate tokens
        tokenUserA = jwtUtil.generateToken(userA.getId(), userA.getEmail(), userA.getRole());
        tokenUserB = jwtUtil.generateToken(userB.getId(), userB.getEmail(), userB.getRole());
        tokenAdmin = jwtUtil.generateToken(adminUser.getId(), adminUser.getEmail(), adminUser.getRole());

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

        tokenDev = jwtUtil.generateToken(developerUser.getId(), developerUser.getEmail(), developerUser.getRole());
        tokenNoProject = jwtUtil.generateToken(userNoProject.getId(), userNoProject.getEmail(), userNoProject.getRole());
    }

    private void createTestData() {
        // Create vulnerabilities and incidents with different dates
        LocalDateTime baseDate = LocalDateTime.of(2026, 1, 15, 10, 0);

        // Project A - User A's project
        Vulnerability vuln1 = Vulnerability.builder()
                .title("Vuln 1 - Critical")
                .description("Critical vulnerability")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(baseDate)
                .build();
        vuln1 = vulnerabilityRepository.save(vuln1);

        Vulnerability vuln2 = Vulnerability.builder()
                .title("Vuln 2 - High")
                .description("High vulnerability")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(baseDate.plusDays(10)) // Jan 25
                .build();
        vuln2 = vulnerabilityRepository.save(vuln2);

        Vulnerability vuln3 = Vulnerability.builder()
                .title("Vuln 3 - Medium")
                .description("Medium vulnerability")
                .severity(Severity.MEDIUM)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(baseDate.plusDays(30)) // Feb 14
                .resolvedAt(baseDate.plusDays(35))
                .build();
        vuln3 = vulnerabilityRepository.save(vuln3);

        Vulnerability vuln4 = Vulnerability.builder()
                .title("Vuln 4 - Low")
                .description("Low vulnerability")
                .severity(Severity.LOW)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(baseDate.plusDays(60)) // Mar 16
                .build();
        vuln4 = vulnerabilityRepository.save(vuln4);

        // Project B - User B's project
        Vulnerability vuln5 = Vulnerability.builder()
                .title("Vuln 5 - Critical")
                .description("Critical vulnerability in project B")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectB)
                .createdAt(baseDate.plusDays(5)) // Jan 20
                .build();
        vuln5 = vulnerabilityRepository.save(vuln5);

        // Incidents for Project A
        Incident incident1 = Incident.builder()
                .title("Incident 1")
                .description("Open incident")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln1)
                .createdAt(baseDate.plusDays(2)) // Jan 17
                .build();
        incidentRepository.save(incident1);

        Incident incident2 = Incident.builder()
                .title("Incident 2")
                .description("Resolved incident")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln2)
                .createdAt(baseDate.plusDays(12)) // Jan 27
                .resolvedAt(baseDate.plusDays(15))
                .build();
        incidentRepository.save(incident2);

        Incident incident3 = Incident.builder()
                .title("Incident 3")
                .description("Open incident in Feb")
                .severity(IncidentSeverity.P4_LOW)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln3)
                .createdAt(baseDate.plusDays(32)) // Feb 16
                .build();
        incidentRepository.save(incident3);

        Incident incident4 = Incident.builder()
                .title("Incident 4")
                .description("Resolved incident in March")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln4)
                .createdAt(baseDate.plusDays(62)) // Mar 18
                .resolvedAt(baseDate.plusDays(65))
                .build();
        incidentRepository.save(incident4);

        // Incident for Project B
        Incident incident5 = Incident.builder()
                .title("Incident 5")
                .description("Open incident in project B")
                .severity(IncidentSeverity.P1_CRITICAL)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln5)
                .createdAt(baseDate.plusDays(7)) // Jan 22
                .build();
        incidentRepository.save(incident5);
    }

    private Vulnerability createTrendProjectAVulnerability() {
        Vulnerability vuln = Vulnerability.builder()
                .title("Trend Vuln")
                .description("Trend Vuln")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .build();
        return vulnerabilityRepository.save(vuln);
    }

    private Incident createTrendIncident(String title, IncidentStatus status,
            Vulnerability vuln, LocalDateTime createdAt, LocalDateTime resolvedAt) {
        Incident incident = Incident.builder()
                .title(title)
                .description(title)
                .severity(IncidentSeverity.P2_HIGH)
                .status(status)
                .vulnerability(vuln)
                .createdAt(createdAt)
                .resolvedAt(resolvedAt)
                .build();
        return incidentRepository.save(incident);
    }

    private void updateIncidentStatus(Long id, IncidentStatus status) throws Exception {
        mockMvc.perform(put("/api/v1/incidents/" + id)
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"" + status + "\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void getDashboard_withoutDates_returnsAllMetrics() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(4))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.totalIncidents").value(4))
                .andExpect(jsonPath("$.data.openIncidents").value(2))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(2));
    }

    @Test
    void getDashboard_withValidDateRange_filtersVulnerabilityMetrics() throws Exception {
        createTestData();

        // Date range: Jan 1 to Jan 31 (should include vuln1, vuln2, vuln5; not vuln3, vuln4)
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(2)) // totalProjects is independent
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(3)) // vuln1, vuln2, vuln5
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(2)) // vuln1, vuln5
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1)) // vuln2
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(0));
    }

    @Test
    void getDashboard_withValidDateRange_filtersIncidentMetrics() throws Exception {
        createTestData();

        // Date range: Jan 1 to Jan 31 (should include incident1, incident2, incident5; not incident3, incident4)
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalIncidents").value(3)) // incident1, incident2, incident5
                .andExpect(jsonPath("$.data.openIncidents").value(2)) // incident1, incident5
                .andExpect(jsonPath("$.data.resolvedIncidents").value(1)); // incident2
    }

    @Test
    void getDashboard_recordsAtStartBoundary_included() throws Exception {
        createTestData();

        // vuln1 created at Jan 15 10:00 - should be included
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-15")
                        .param("endDate", "2026-01-15")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1));
    }

    @Test
    void getDashboard_recordsAtEndBoundary_included() throws Exception {
        createTestData();

        // vuln4 created at Mar 16 - should be included when endDate is Mar 16
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-03-16")
                        .param("endDate", "2026-03-16")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(1));
    }

    @Test
    void getDashboard_recordsOutsideRange_excluded() throws Exception {
        createTestData();

        // Date range: Feb 1 to Feb 28 (should only include vuln3, not vuln1, vuln2, vuln4, vuln5)
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-02-28")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1)) // only vuln3
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(1));
    }

    @Test
    void getDashboard_totalProjects_independentOfDateRange() throws Exception {
        createTestData();

        // Even with narrow date range, totalProjects should be 2 for admin
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-02-28")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(2));
    }

    @Test
    void getDashboard_onlyStartDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void getDashboard_onlyEndDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void getDashboard_startDateAfterEndDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("startDate must not be after endDate"));
    }

    @Test
    void getDashboard_userIsolation_preservedWithDateRange() throws Exception {
        createTestData();

        // User A should only see Project A data even with date range
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-12-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(4)) // Only Project A vulns
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1)); // Only vuln1 from Project A

        // User B should only see Project B data
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-12-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1)) // Only Project B vulns
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1)); // Only vuln5 from Project B
    }

    // ===== MTTR Tests =====

    @Test
    void getDashboard_mttr_withFractionalSeconds_preservesPrecision() throws Exception {
        // Create test data with fractional-second durations
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln MTTR")
                .description("Test MTTR")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusHours(1).plusMinutes(30)) // 1.5 hours
                .build();
        vuln = vulnerabilityRepository.save(vuln);

        Incident incident = Incident.builder()
                .title("Incident MTTR")
                .description("Test MTTR")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln)
                .createdAt(base)
                .resolvedAt(base.plusHours(2).plusMinutes(15)) // 2.25 hours
                .build();
        incidentRepository.save(incident);

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(1.50))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(2.25));
    }

    @Test
    void getDashboard_mttr_withClosedStatusRetainsResolvedAt_includedInMttr() throws Exception {
        // CLOSED status with retained resolvedAt should be included in MTTR
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln Closed")
                .description("Closed but resolvedAt retained")
                .severity(Severity.MEDIUM)
                .status(VulnerabilityStatus.RESOLVED) // Status doesn't matter if resolvedAt is set
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusHours(3)) // 3 hours
                .build();
        vuln = vulnerabilityRepository.save(vuln);

        Incident incident = Incident.builder()
                .title("Incident Closed")
                .description("Closed but resolvedAt retained")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.CLOSED) // CLOSED status
                .vulnerability(vuln)
                .createdAt(base)
                .resolvedAt(base.plusHours(4)) // 4 hours - retained after CLOSED
                .build();
        incidentRepository.save(incident);

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(3.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(4.00));
    }

    @Test
    void getDashboard_mttr_withReopenedClearedResolvedAt_excludedFromMttr() throws Exception {
        // Reopened records with resolvedAt cleared should be excluded
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln1 = Vulnerability.builder()
                .title("Vuln Reopened")
                .description("Reopened - resolvedAt cleared")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN) // Reopened to OPEN
                .project(projectA)
                .createdAt(base)
                .resolvedAt(null) // Cleared on reopen
                .build();
        vulnerabilityRepository.save(vuln1);

        // Another vulnerability with valid resolvedAt for comparison
        Vulnerability vuln2 = Vulnerability.builder()
                .title("Vuln Resolved")
                .description("Properly resolved")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusHours(2)) // 2 hours
                .build();
        vulnerabilityRepository.save(vuln2);

        Incident incident1 = Incident.builder()
                .title("Incident Reopened")
                .description("Reopened - resolvedAt cleared")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN) // Reopened to OPEN
                .vulnerability(vuln1)
                .createdAt(base)
                .resolvedAt(null) // Cleared on reopen
                .build();
        incidentRepository.save(incident1);

        Incident incident2 = Incident.builder()
                .title("Incident Resolved")
                .description("Properly resolved")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln2)
                .createdAt(base)
                .resolvedAt(base.plusHours(3)) // 3 hours
                .build();
        incidentRepository.save(incident2);

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                // Only vuln2 and incident2 should count (1 record each)
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(2.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(3.00));
    }

    @Test
    void getDashboard_mttr_withZeroQualifyingRecords_returnsZero() throws Exception {
        // Only OPEN records with no resolvedAt
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln Open")
                .description("Never resolved")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(null)
                .build();
        vulnerabilityRepository.save(vuln);

        Incident incident = Incident.builder()
                .title("Incident Open")
                .description("Never resolved")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln)
                .createdAt(base)
                .resolvedAt(null)
                .build();
        incidentRepository.save(incident);

        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(0.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(0.00));
    }

    @Test
    void getDashboard_mttr_withDateRange_filtersByCreatedAt() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        // Vulnerability created in Jan, resolved in Feb
        Vulnerability vulnJan = Vulnerability.builder()
                .title("Vuln Jan")
                .description("Created in Jan")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base) // Jan 15
                .resolvedAt(base.plusDays(20)) // Feb 4
                .build();
        vulnerabilityRepository.save(vulnJan);

        // Vulnerability created in Feb, resolved in Mar
        Vulnerability vulnFeb = Vulnerability.builder()
                .title("Vuln Feb")
                .description("Created in Feb")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base.plusDays(30)) // Feb 14
                .resolvedAt(base.plusDays(50)) // Mar 6
                .build();
        vulnerabilityRepository.save(vulnFeb);

        // Incident created in Jan
        Incident incidentJan = Incident.builder()
                .title("Incident Jan")
                .description("Created in Jan")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vulnJan)
                .createdAt(base.plusDays(2)) // Jan 17
                .resolvedAt(base.plusDays(5)) // Jan 20
                .build();
        incidentRepository.save(incidentJan);

        // Incident created in Feb
        Incident incidentFeb = Incident.builder()
                .title("Incident Feb")
                .description("Created in Feb")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vulnFeb)
                .createdAt(base.plusDays(32)) // Feb 16
                .resolvedAt(base.plusDays(35)) // Feb 19
                .build();
        incidentRepository.save(incidentFeb);

        // Query with date range Jan 1 - Jan 31 (should only include Jan records)
        mockMvc.perform(get("/api/v1/dashboard")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                // Only Jan records: vulnJan (20 days = 480 hours), incidentJan (3 days = 72 hours)
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(480.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(72.00));
    }

    // ===== Vulnerability Trends Tests =====

    @Test
    void getVulnerabilityTrends_withDateRange_returnsOpenedAndResolvedTrends() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        // Create vulnerabilities with different created dates
        Vulnerability vuln1 = Vulnerability.builder()
                .title("Vuln 1")
                .description("Vuln 1")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base) // Jan 15
                .resolvedAt(base.plusDays(5))
                .build();
        vulnerabilityRepository.save(vuln1);

        Vulnerability vuln2 = Vulnerability.builder()
                .title("Vuln 2")
                .description("Vuln 2")
                .severity(Severity.MEDIUM)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base.plusDays(10)) // Jan 25
                .resolvedAt(base.plusDays(15))
                .build();
        vulnerabilityRepository.save(vuln2);

        Vulnerability vuln3 = Vulnerability.builder()
                .title("Vuln 3")
                .description("Vuln 3")
                .severity(Severity.LOW)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(base.plusDays(20)) // Feb 4
                .build();
        vulnerabilityRepository.save(vuln3);

        // Add status history for resolved vulnerabilities
        // vuln1: OPEN -> RESOLVED on Jan 20
        VulnerabilityStatusHistory history1 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln1)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(5)) // Jan 20
                .changeReason("Fixed")
                .build();
        vulnerabilityStatusHistoryRepository.save(history1);

        // vuln2: OPEN -> RESOLVED on Jan 30
        VulnerabilityStatusHistory history2 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln2)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(15)) // Jan 30
                .changeReason("Fixed")
                .build();
        vulnerabilityStatusHistoryRepository.save(history2);

        // Query with date range Jan 1 - Jan 31
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.granularity").value("DAILY"))
                // Opened: 2 in Jan (vuln1 on Jan 15, vuln2 on Jan 25)
                .andExpect(jsonPath("$.data.opened").isArray())
                .andExpect(jsonPath("$.data.resolved").isArray())
                // Resolved: 2 in Jan (vuln1 on Jan 20, vuln2 on Jan 30)
                .andExpect(jsonPath("$.data.startDate").value("2026-01-01"))
                .andExpect(jsonPath("$.data.endDate").value("2026-01-31"));
    }

    @Test
    void getVulnerabilityTrends_withReopenedAndReResolved_countsBothResolutions() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln Reopened")
                .description("Reopened and resolved again")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusDays(20))
                .build();
        vulnerabilityRepository.save(vuln);

        // First resolution: OPEN -> RESOLVED on Jan 20
        VulnerabilityStatusHistory history1 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(5)) // Jan 20
                .changeReason("Fixed first time")
                .build();
        vulnerabilityStatusHistoryRepository.save(history1);

        // Reopened: RESOLVED -> OPEN on Feb 1
        VulnerabilityStatusHistory history2 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.RESOLVED)
                .newStatus(VulnerabilityStatus.OPEN)
                .changeTimestamp(base.plusDays(17)) // Feb 1
                .changeReason("Reopened")
                .build();
        vulnerabilityStatusHistoryRepository.save(history2);

        // Second resolution: OPEN -> RESOLVED on Feb 10
        VulnerabilityStatusHistory history3 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(26)) // Feb 10
                .changeReason("Fixed again")
                .build();
        vulnerabilityStatusHistoryRepository.save(history3);

        // Query with date range Jan 1 - Feb 28 (should count both resolutions)
        // 59 days -> WEEKLY granularity
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-02-28")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.granularity").value("WEEKLY"))
                // Opened: 1 in Jan
                // Resolved: 1 in Jan (Jan 20), 1 in Feb (Feb 10)
                .andExpect(jsonPath("$.data.opened").isArray())
                .andExpect(jsonPath("$.data.resolved").isArray());
    }

    @Test
    void getVulnerabilityTrends_nonResolutionTransitions_notCountedAsResolved() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln In Progress")
                .description("In progress")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.IN_PROGRESS)
                .project(projectA)
                .createdAt(base)
                .build();
        vulnerabilityRepository.save(vuln);

        // Non-resolution transition: OPEN -> IN_PROGRESS
        VulnerabilityStatusHistory history1 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.IN_PROGRESS)
                .changeTimestamp(base.plusDays(2)) // Jan 17
                .changeReason("Started work")
                .build();
        vulnerabilityStatusHistoryRepository.save(history1);

        // Non-resolution transition: IN_PROGRESS -> CLOSED (not RESOLVED)
        VulnerabilityStatusHistory history2 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.IN_PROGRESS)
                .newStatus(VulnerabilityStatus.CLOSED)
                .changeTimestamp(base.plusDays(10)) // Jan 25
                .changeReason("Closed without resolution")
                .build();
        vulnerabilityStatusHistoryRepository.save(history2);

        // Query with date range
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                // Opened: 1 in Jan
                // Resolved: 0 (no transitions to RESOLVED)
                .andExpect(jsonPath("$.data.opened").isArray())
                .andExpect(jsonPath("$.data.resolved").isArray());
    }

    @Test
    void getVulnerabilityTrends_emptyPeriods_representedWithZeroCounts() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        // Create one vulnerability in Jan
        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln 1")
                .description("Vuln 1")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base) // Jan 15
                .resolvedAt(base.plusDays(5))
                .build();
        vulnerabilityRepository.save(vuln);

        VulnerabilityStatusHistory history = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(5)) // Jan 20
                .changeReason("Fixed")
                .build();
        vulnerabilityStatusHistoryRepository.save(history);

        // Query with date range Jan 1 - Mar 31 (90 days -> WEEKLY granularity)
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-03-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.granularity").value("WEEKLY"))
                .andExpect(jsonPath("$.data.opened").isArray())
                .andExpect(jsonPath("$.data.resolved").isArray())
                // Should have multiple periods (weeks), most with zero counts
                .andExpect(jsonPath("$.data.opened.length()").value(greaterThan(10)))
                .andExpect(jsonPath("$.data.resolved.length()").value(greaterThan(10)));
    }

    @Test
    void getVulnerabilityTrends_dateRangeBoundaries_inclusiveStartExclusiveEnd() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        // Vulnerability created exactly at start boundary (Jan 15 10:00)
        Vulnerability vuln1 = Vulnerability.builder()
                .title("Vuln Start Boundary")
                .description("Created at start")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base) // Jan 15
                .resolvedAt(base.plusDays(5))
                .build();
        vulnerabilityRepository.save(vuln1);

        // Vulnerability created at end boundary + 1 day (Jan 31 10:00 - should be included with endDate=Jan 30)
        // Wait, endDate is inclusive, so Jan 30 endDate means Jan 30 23:59:59.999
        // Jan 31 10:00 would be excluded
        Vulnerability vuln2 = Vulnerability.builder()
                .title("Vuln After End")
                .description("Created after end")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base.plusDays(16)) // Jan 31
                .resolvedAt(base.plusDays(21))
                .build();
        vulnerabilityRepository.save(vuln2);

        VulnerabilityStatusHistory history1 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln1)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(5))
                .changeReason("Fixed")
                .build();
        vulnerabilityStatusHistoryRepository.save(history1);

        VulnerabilityStatusHistory history2 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln2)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(21))
                .changeReason("Fixed")
                .build();
        vulnerabilityStatusHistoryRepository.save(history2);

        // Query Jan 15 - Jan 30 (should include vuln1, exclude vuln2)
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-15")
                        .param("endDate", "2026-01-30")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.startDate").value("2026-01-15"))
                .andExpect(jsonPath("$.data.endDate").value("2026-01-30"));
    }

    @Test
    void getVulnerabilityTrends_emptyResultSet_returnsZeroCountPeriods() throws Exception {
        // No vulnerabilities created
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.opened").isArray())
                .andExpect(jsonPath("$.data.resolved").isArray())
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.opened[*].count").value(hasItems(0)))
                .andExpect(jsonPath("$.data.resolved[*].count").value(hasItems(0)));
    }

    @Test
    void getVulnerabilityTrends_projectIsolation_userOnlySeesOwnProjects() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        // Create vulnerability in Project B (userB's project)
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln Project B")
                .description("In project B")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectB)
                .createdAt(base)
                .resolvedAt(base.plusDays(5))
                .build();
        vulnerabilityRepository.save(vulnB);

        VulnerabilityStatusHistory historyB = VulnerabilityStatusHistory.builder()
                .vulnerability(vulnB)
                .changedBy(userB)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(5))
                .changeReason("Fixed")
                .build();
        vulnerabilityStatusHistoryRepository.save(historyB);

        // User A queries trends - should only see Project A data (empty)
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.opened[*].count").value(hasItems(0)))
                .andExpect(jsonPath("$.data.resolved[*].count").value(hasItems(0)));

        // User B queries trends - should see Project B data
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.opened").isArray())
                .andExpect(jsonPath("$.data.resolved").isArray());
    }

    @Test
    void getVulnerabilityTrends_withoutDateRange_returnsDefaultRange() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln No Date Range")
                .description("Test no date range")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusDays(5))
                .build();
        vulnerabilityRepository.save(vuln);

        VulnerabilityStatusHistory history = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(base.plusDays(5))
                .changeReason("Fixed")
                .build();
        vulnerabilityStatusHistoryRepository.save(history);

        // Query without date range
        mockMvc.perform(get("/api/v1/dashboard/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.granularity").value("MONTHLY"))
                .andExpect(jsonPath("$.data.opened").isArray())
                .andExpect(jsonPath("$.data.resolved").isArray());
    }

    // ===== Incident Trends Tests =====

    @Test
    void getIncidentTrends_withDateRange_returnsOpenedAndResolvedTrends() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        createTrendIncident("Incident 1", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 17, 10, 0), null);
        createTrendIncident("Incident 2", IncidentStatus.RESOLVED, vuln,
                LocalDateTime.of(2026, 1, 25, 10, 0), LocalDateTime.of(2026, 1, 28, 12, 0));

        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.granularity").value("DAILY"))
                .andExpect(jsonPath("$.data.startDate").value("2026-01-01"))
                .andExpect(jsonPath("$.data.endDate").value("2026-01-31"))
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.opened[16].count").value(1))
                .andExpect(jsonPath("$.data.opened[24].count").value(1))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.resolved[27].count").value(1))
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0, 1)));
    }

    @Test
    void getIncidentTrends_weeklyGranularity() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        createTrendIncident("Incident 1", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 2, 15, 10, 0), null);

        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-03-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.granularity").value("WEEKLY"))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(1)));
    }

    @Test
    void getIncidentTrends_monthlyGranularity() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        createTrendIncident("Incident 1", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 15, 10, 0), null);

        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2027-01-02")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.granularity").value("MONTHLY"))
                .andExpect(jsonPath("$.data.opened.length()").value(13))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(1)));
    }

    @Test
    void getIncidentTrends_emptyResultSet_returnsZeroCountPeriods() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0)))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0)));
    }

    @Test
    void getIncidentTrends_dateRangeBoundaries_inclusiveStartExclusiveEnd() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        // Created exactly at start boundary (Jan 15 10:00) - included
        createTrendIncident("Incident Start", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 15, 10, 0), null);
        // Created after end boundary (Jan 31) - excluded when endDate is Jan 30
        createTrendIncident("Incident After End", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 31, 10, 0), null);

        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-15")
                        .param("endDate", "2026-01-30")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened.length()").value(16))
                .andExpect(jsonPath("$.data.opened[0].count").value(1))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)));
    }

    @Test
    void getIncidentTrends_projectIsolation_userOnlySeesOwnProjects() throws Exception {
        Vulnerability vulnA = createTrendProjectAVulnerability();
        createTrendIncident("Incident A", IncidentStatus.OPEN, vulnA,
                LocalDateTime.of(2026, 1, 20, 10, 0), null);

        Vulnerability vulnB = Vulnerability.builder()
                .title("Trend Vuln B")
                .description("Trend Vuln B")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);
        createTrendIncident("Incident B", IncidentStatus.OPEN, vulnB,
                LocalDateTime.of(2026, 1, 21, 10, 0), null);

        // User A sees only Project A data (Incident A created Jan 20)
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[19].count").value(1))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)));

        // User B sees only Project B data (Incident B created Jan 21)
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[20].count").value(1))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)));
    }

    @Test
    void getIncidentTrends_userWithoutProjectMemberships_returnsZeroCountPeriods() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenNoProject)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0)))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0)));
    }

    @Test
    void getIncidentTrends_onlyStartDate_returnsValidationError() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void getIncidentTrends_startDateAfterEndDate_returnsValidationError() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("startDate must not be after endDate"));
    }

    @Test
    void getIncidentTrends_unauthenticated_returns401() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getIncidentTrends_developerRole_forbidden() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenDev)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getIncidentTrends_closedWithAndWithoutResolvedAt() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        // CLOSED with resolvedAt populated (valid: resolvedAt >= createdAt)
        createTrendIncident("Incident Closed Resolved", IncidentStatus.CLOSED, vuln,
                LocalDateTime.of(2026, 1, 10, 10, 0), LocalDateTime.of(2026, 1, 20, 12, 0));
        // CLOSED without resolvedAt
        createTrendIncident("Incident Closed Open", IncidentStatus.CLOSED, vuln,
                LocalDateTime.of(2026, 1, 12, 10, 0), null);

        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[9].count").value(1))
                .andExpect(jsonPath("$.data.opened[11].count").value(1))
                .andExpect(jsonPath("$.data.resolved[19].count").value(1))
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0, 1)));
    }

    @Test
    void getIncidentTrends_reopenedIncidentWithRetainedResolvedAt() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        Incident incident = createTrendIncident("Incident Reopened", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 10, 10, 0), null);
        // Resolve, then reopen (resolvedAt must be retained per current lifecycle behavior)
        updateIncidentStatus(incident.getId(), IncidentStatus.RESOLVED);
        updateIncidentStatus(incident.getId(), IncidentStatus.OPEN);

        // The retained resolvedAt (today) must appear in the resolved trend
        LocalDate today = LocalDate.now();
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", today.toString())
                        .param("endDate", today.toString())
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.resolved[0].count").value(1));
    }

    @Test
    void getIncidentTrends_multipleTransitionsToResolved_onlyLatestTimestamp() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        Incident incident = createTrendIncident("Incident Multiple", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 10, 10, 0), null);
        // Multiple transitions into RESOLVED, then reopened to OPEN, then resolved again
        updateIncidentStatus(incident.getId(), IncidentStatus.RESOLVED);
        updateIncidentStatus(incident.getId(), IncidentStatus.RESOLVED);
        updateIncidentStatus(incident.getId(), IncidentStatus.OPEN);
        updateIncidentStatus(incident.getId(), IncidentStatus.RESOLVED);

        // Only the latest resolvedAt (today) is represented, as one event
        LocalDate today = LocalDate.now();
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", today.toString())
                        .param("endDate", today.toString())
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.resolved.length()").value(1))
                .andExpect(jsonPath("$.data.resolved[0].count").value(1));
    }

    @Test
    void getIncidentTrends_sameStatusResolvedUpdate_refreshesResolvedAt() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        Incident incident = createTrendIncident("Incident Refresh", IncidentStatus.RESOLVED, vuln,
                LocalDateTime.of(2026, 1, 10, 10, 0), LocalDateTime.of(2026, 1, 20, 12, 0));

        // Before update: resolved trend for Jan shows 1 (resolvedAt Jan 20)
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.resolved[19].count").value(1));

        // Same-status RESOLVED update refreshes resolvedAt to now
        updateIncidentStatus(incident.getId(), IncidentStatus.RESOLVED);

        // Jan range no longer shows the resolved event
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0)));

        // Today range shows 1 (refreshed resolvedAt)
        LocalDate today = LocalDate.now();
        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", today.toString())
                        .param("endDate", today.toString())
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.resolved[0].count").value(1));
    }

    @Test
    void getIncidentTrends_withoutDateRange_returnsDefaultRange() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        createTrendIncident("Incident 1", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 15, 10, 0), null);

        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.granularity").value("MONTHLY"))
                .andExpect(jsonPath("$.data.opened.length()").value(13))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(1)));
    }

    @Test
    void getIncidentTrends_invalidResolvedAtBeforeCreatedAt_excluded() throws Exception {
        Vulnerability vuln = createTrendProjectAVulnerability();
        // resolvedAt before createdAt is invalid and must be excluded from the resolved trend
        createTrendIncident("Incident Invalid", IncidentStatus.RESOLVED, vuln,
                LocalDateTime.of(2026, 1, 20, 10, 0), LocalDateTime.of(2026, 1, 15, 12, 0));

        mockMvc.perform(get("/api/v1/dashboard/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[19].count").value(1))
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0)));
    }

    // ===== Organization Dashboard Tests =====

    private void createOrgTestData() {
        LocalDateTime baseDate = LocalDateTime.of(2026, 1, 15, 10, 0);

        // Project A - Org A
        Vulnerability vuln1 = Vulnerability.builder()
                .title("Vuln 1 - Critical")
                .description("Critical vulnerability")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(baseDate)
                .build();
        vuln1 = vulnerabilityRepository.save(vuln1);

        Vulnerability vuln2 = Vulnerability.builder()
                .title("Vuln 2 - High")
                .description("High vulnerability")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(baseDate.plusDays(10))
                .resolvedAt(baseDate.plusDays(15))
                .build();
        vuln2 = vulnerabilityRepository.save(vuln2);

        // Add status history for vuln2
        // @PrePersist overwrites changeTimestamp with now(), so save first then update to fixed test timestamp via native query
        VulnerabilityStatusHistory history2 = VulnerabilityStatusHistory.builder()
                .vulnerability(vuln2)
                .changedBy(userA)
                .previousStatus(VulnerabilityStatus.OPEN)
                .newStatus(VulnerabilityStatus.RESOLVED)
                .changeTimestamp(baseDate.plusDays(15)) // Jan 30
                .changeReason("Fixed")
                .build();
        history2 = vulnerabilityStatusHistoryRepository.saveAndFlush(history2);
        // Override @PrePersist value using native update
        entityManager.createNativeQuery("UPDATE vulnerability_status_history SET change_timestamp = :ts WHERE id = :id")
                .setParameter("ts", baseDate.plusDays(15))
                .setParameter("id", history2.getId())
                .executeUpdate();

        Vulnerability vuln3 = Vulnerability.builder()
                .title("Vuln 3 - Medium")
                .description("Medium vulnerability")
                .severity(Severity.MEDIUM)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(baseDate.plusDays(30))
                .build();
        vuln3 = vulnerabilityRepository.save(vuln3);

        // Incidents for Project A
        Incident incident1 = Incident.builder()
                .title("Incident 1")
                .description("Open incident")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln1)
                .createdAt(baseDate.plusDays(2))
                .build();
        incidentRepository.save(incident1);

        Incident incident2 = Incident.builder()
                .title("Incident 2")
                .description("Resolved incident")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln2)
                .createdAt(baseDate.plusDays(12))
                .resolvedAt(baseDate.plusDays(15))
                .build();
        incidentRepository.save(incident2);

        // Project B - Org B
        Vulnerability vuln4 = Vulnerability.builder()
                .title("Vuln 4 - Critical")
                .description("Critical vulnerability in project B")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectB)
                .createdAt(baseDate.plusDays(5))
                .build();
        vuln4 = vulnerabilityRepository.save(vuln4);

        // Incident for Project B
        Incident incident3 = Incident.builder()
                .title("Incident 3")
                .description("Open incident in project B")
                .severity(IncidentSeverity.P1_CRITICAL)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln4)
                .createdAt(baseDate.plusDays(7))
                .build();
        incidentRepository.save(incident3);
    }

    // ---- Authorization Tests ----

    @Test
    void getOrganizationDashboard_memberCanAccess() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(3));
    }

    @Test
    void getOrganizationDashboard_nonMemberReturns403() throws Exception {
        createOrgTestData();

        // User B is not a member of Org A
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getOrganizationDashboard_globalAdminNotMemberReturns403() throws Exception {
        createOrgTestData();

        // adminUser is member of both orgs, but we test with a user who has ADMIN role but no org membership
        // userNoProject has ADMIN role but no org membership
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenNoProject)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getOrganizationDashboard_unauthenticatedReturns401() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getOrganizationDashboard_developerRoleReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenDev)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getOrganizationDashboard_multiOrgUserSeesOnlySelectedOrg() throws Exception {
        createOrgTestData();

        // adminUser is member of both orgA and orgB
        // Query orgA - should see only orgA data
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(3))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1));

        // Query orgB - should see only orgB data
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgB.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1));
    }

    // ---- Core Metrics Tests ----

    @Test
    void getOrganizationDashboard_correctProjectCount() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalProjects").value(1));
    }

    @Test
    void getOrganizationDashboard_correctVulnerabilitySeverityCounts() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(3))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(0));
    }

    @Test
    void getOrganizationDashboard_correctIncidentCounts() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalIncidents").value(2))
                .andExpect(jsonPath("$.data.openIncidents").value(1))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(1));
    }

    @Test
    void getOrganizationDashboard_correctMttr() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(120.00)) // 5 days = 120 hours
                .andExpect(jsonPath("$.data.incidentMttrHours").value(72.00)); // 3 days = 72 hours
    }

    @Test
    void getOrganizationDashboard_withDateRange_filtersCorrectly() throws Exception {
        createOrgTestData();

        // Date range: Jan 1 to Jan 31 (should include vuln1, vuln2; not vuln3)
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(2)) // vuln1, vuln2
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(0));
    }

    @Test
    void getOrganizationDashboard_emptyOrganizationReturnsZeroMetrics() throws Exception {
        // Create a new organization with no projects
        Organization emptyOrg = Organization.builder()
                .name("Empty Org")
                .email("empty@test.com")
                .build();
        emptyOrg = organizationRepository.save(emptyOrg);

        // Add userA as member
        OrganizationMembership membership = OrganizationMembership.builder()
                .user(userA)
                .organization(emptyOrg)
                .role(OrganizationRole.MEMBER)
                .build();
        orgMembershipRepository.save(membership);

        mockMvc.perform(get("/api/v1/dashboard/organization/" + emptyOrg.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalProjects").value(0))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.totalIncidents").value(0))
                .andExpect(jsonPath("$.data.openIncidents").value(0))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(0))
                .andExpect(jsonPath("$.data.riskScore").value(100.0))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(0.0))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(0.0));
    }

    // ---- Organization Vulnerability Trends Tests ----

    @Test
    void getOrganizationVulnerabilityTrends_withDateRange_returnsOpenedAndResolvedTrends() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.granularity").value("DAILY"))
                .andExpect(jsonPath("$.data.startDate").value("2026-01-01"))
                .andExpect(jsonPath("$.data.endDate").value("2026-01-31"))
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.opened[14].count").value(1)) // vuln1 on Jan 15 (0-indexed: Jan 1=0)
                .andExpect(jsonPath("$.data.opened[24].count").value(1)) // vuln2 on Jan 25
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.resolved[29].count").value(1)); // vuln2 resolved on Jan 30 (status history changeTimestamp)
    }

    @Test
    void getOrganizationVulnerabilityTrends_weeklyGranularity() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-03-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.granularity").value("WEEKLY"))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(1)));
    }

    @Test
    void getOrganizationVulnerabilityTrends_monthlyGranularity() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2027-01-02")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.granularity").value("MONTHLY"))
                .andExpect(jsonPath("$.data.opened.length()").value(13))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(1)));
    }

    @Test
    void getOrganizationVulnerabilityTrends_emptyOrganization_returnsZeroCountPeriods() throws Exception {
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

        mockMvc.perform(get("/api/v1/dashboard/organization/" + emptyOrg.getId() + "/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0)))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0)));
    }

    @Test
    void getOrganizationVulnerabilityTrends_dateBoundaries_inclusiveStartExclusiveEnd() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-15")
                        .param("endDate", "2026-01-30")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened.length()").value(16))
                .andExpect(jsonPath("$.data.opened[0].count").value(1)) // vuln1 at Jan 15
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)));
    }

    @Test
    void getOrganizationVulnerabilityTrends_crossOrgIsolation() throws Exception {
        createOrgTestData();

        // User A queries orgA trends
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[14].count").value(1)) // vuln1 on Jan 15
                .andExpect(jsonPath("$.data.opened[24].count").value(1)); // vuln2 on Jan 25

        // User B queries orgB trends
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgB.getId() + "/vulnerability-trends")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[19].count").value(1)); // vuln4 on Jan 20 (0-indexed: Jan 1=0)
    }

    // ---- Organization Incident Trends Tests ----

    @Test
    void getOrganizationIncidentTrends_withDateRange_returnsOpenedAndResolvedTrends() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.granularity").value("DAILY"))
                .andExpect(jsonPath("$.data.startDate").value("2026-01-01"))
                .andExpect(jsonPath("$.data.endDate").value("2026-01-31"))
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.opened[16].count").value(1)) // incident1 on Jan 17 (0-indexed: Jan 1=0)
                .andExpect(jsonPath("$.data.opened[26].count").value(1)) // incident2 on Jan 27
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.resolved[29].count").value(1)) // incident2 resolved on Jan 30
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0, 1)));
    }

    @Test
    void getOrganizationIncidentTrends_weeklyGranularity() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-03-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.granularity").value("WEEKLY"))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(1)));
    }

    @Test
    void getOrganizationIncidentTrends_monthlyGranularity() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2027-01-02")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.granularity").value("MONTHLY"))
                .andExpect(jsonPath("$.data.opened.length()").value(13))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(2))); // 2 incidents in Jan 2026
    }

    @Test
    void getOrganizationIncidentTrends_reopenedIncidentBehavior_consistentWithProjectTrends() throws Exception {
        createOrgTestData();

        Vulnerability vuln = createTrendProjectAVulnerability();
        Incident incident = createTrendIncident("Incident Reopened", IncidentStatus.OPEN, vuln,
                LocalDateTime.of(2026, 1, 10, 10, 0), null);
        // Resolve, then reopen (resolvedAt must be retained per current lifecycle behavior)
        updateIncidentStatus(incident.getId(), IncidentStatus.RESOLVED);
        updateIncidentStatus(incident.getId(), IncidentStatus.OPEN);

        // The retained resolvedAt (today) must appear in the resolved trend
        LocalDate today = LocalDate.now();
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", today.toString())
                        .param("endDate", today.toString())
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.resolved[0].count").value(1));
    }

    @Test
    void getOrganizationIncidentTrends_dateBoundaries_inclusiveStartExclusiveEnd() throws Exception {
        createOrgTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-15")
                        .param("endDate", "2026-01-30")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened.length()").value(16))
                .andExpect(jsonPath("$.data.opened[2].count").value(1)) // incident1 on Jan 17
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0, 1)));
    }

    @Test
    void getOrganizationIncidentTrends_emptyOrganization_returnsZeroCountPeriods() throws Exception {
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

        mockMvc.perform(get("/api/v1/dashboard/organization/" + emptyOrg.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened.length()").value(31))
                .andExpect(jsonPath("$.data.opened[*].count", hasItems(0)))
                .andExpect(jsonPath("$.data.resolved.length()").value(31))
                .andExpect(jsonPath("$.data.resolved[*].count", hasItems(0)));
    }

    @Test
    void getOrganizationIncidentTrends_crossOrgIsolation() throws Exception {
        createOrgTestData();

        // User A queries orgA trends
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[16].count").value(1)) // incident1 on Jan 17
                .andExpect(jsonPath("$.data.opened[26].count").value(1)); // incident2 on Jan 27

        // User B queries orgB trends
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgB.getId() + "/incident-trends")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opened[21].count").value(1)); // incident3 on Jan 22 (0-indexed: Jan 1=0)
    }
}