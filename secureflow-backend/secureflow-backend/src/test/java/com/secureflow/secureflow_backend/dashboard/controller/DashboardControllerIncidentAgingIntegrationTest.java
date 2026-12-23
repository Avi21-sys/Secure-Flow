package com.secureflow.secureflow_backend.dashboard.controller;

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

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class DashboardControllerIncidentAgingIntegrationTest {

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
    private Vulnerability vulnA;
    private Vulnerability vulnB;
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

        // Generate tokens
        tokenUserA = jwtUtil.generateToken(userA.getId(), userA.getEmail(), userA.getRole());
        tokenUserB = jwtUtil.generateToken(userB.getId(), userB.getEmail(), userB.getRole());
        tokenAdmin = jwtUtil.generateToken(adminUser.getId(), adminUser.getEmail(), adminUser.getRole());
        tokenDev = jwtUtil.generateToken(developerUser.getId(), developerUser.getEmail(), developerUser.getRole());
        tokenNoProject = jwtUtil.generateToken(userNoProject.getId(), userNoProject.getEmail(), userNoProject.getRole());
    }

    private Incident createIncident(String title, IncidentSeverity severity, IncidentStatus status,
                                    Vulnerability vulnerability, LocalDateTime createdAt) {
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

    private void createTestData() {
        LocalDateTime baseDate = LocalDateTime.of(2026, 1, 15, 10, 0);

        // Project A - User A's project
        createIncident("Incident 1 - Critical", IncidentSeverity.P1_CRITICAL, IncidentStatus.OPEN, vulnA, baseDate);
        createIncident("Incident 2 - High", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnA, baseDate.plusDays(10));
        createIncident("Incident 3 - Resolved", IncidentSeverity.P3_MEDIUM, IncidentStatus.RESOLVED, vulnA, baseDate.plusDays(30));
        createIncident("Incident 4 - Low", IncidentSeverity.P4_LOW, IncidentStatus.OPEN, vulnA, baseDate.plusDays(60));

        // Project B - User B's project
        createIncident("Incident 5 - Critical", IncidentSeverity.P1_CRITICAL, IncidentStatus.OPEN, vulnB, baseDate.plusDays(5));
    }

    // ===== Project-level endpoint tests =====

    @Test
    void getIncidentAging_authorizedAdminAccess() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(4)) // 4 OPEN in admin's projects (3 from projectA + 1 from projectB)
                .andExpect(jsonPath("$.data.agingBuckets").exists())
                .andExpect(jsonPath("$.data.agingBucketsBySeverity").exists());
    }

    @Test
    void getIncidentAging_authorizedAnalystAccess() throws Exception {
        createTestData();

        // Create an analyst user
        User analyst = User.builder()
                .name("Analyst")
                .email("analyst@test.com")
                .password("password")
                .role(Role.ANALYST)
                .enabled(true)
                .build();
        analyst = userRepository.save(analyst);

        ProjectMembership pmAnalyst = ProjectMembership.builder()
                .user(analyst)
                .project(projectA)
                .role(ProjectRole.DEVELOPER)
                .build();
        projectMembershipRepository.save(pmAnalyst);

        String tokenAnalyst = jwtUtil.generateToken(analyst.getId(), analyst.getEmail(), analyst.getRole());

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenAnalyst)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void getIncidentAging_authorizedManagerAccess() throws Exception {
        createTestData();

        User manager = User.builder()
                .name("Manager")
                .email("manager@test.com")
                .password("password")
                .role(Role.MANAGER)
                .enabled(true)
                .build();
        manager = userRepository.save(manager);

        ProjectMembership pmManager = ProjectMembership.builder()
                .user(manager)
                .project(projectA)
                .role(ProjectRole.DEVELOPER)
                .build();
        projectMembershipRepository.save(pmManager);

        String tokenManager = jwtUtil.generateToken(manager.getId(), manager.getEmail(), manager.getRole());

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenManager)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void getIncidentAging_developerRoleForbidden() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenDev)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getIncidentAging_unauthenticatedReturns401() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getIncidentAging_userSeesOnlyOwnProjects() throws Exception {
        createTestData();

        // User A should see only Project A data (3 OPEN incidents)
        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(3));

        // User B should see only Project B data (1 OPEN incident)
        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(1));
    }

    @Test
    void getIncidentAging_userWithoutProjectMemberships_returnsZero() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenNoProject)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(0));
    }

    @Test
    void getIncidentAging_validDateRange() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(2)); // Only Jan incidents
    }

    @Test
    void getIncidentAging_onlyStartDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void getIncidentAging_onlyEndDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void getIncidentAging_startDateAfterEndDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("startDate must not be after endDate"));
    }

    @Test
    void getIncidentAging_noDateParameters() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(3));
    }

    // ===== Organization-level endpoint tests =====

    @Test
    void getOrganizationIncidentAging_memberCanAccess() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(3));
    }

    @Test
    void getOrganizationIncidentAging_nonMemberReturns403() throws Exception {
        createTestData();

        // User B is not a member of Org A
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getOrganizationIncidentAging_globalAdminNotMemberReturns403() throws Exception {
        createTestData();

        // adminUser is member of both orgs, but userNoProject has ADMIN role but no org membership
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenNoProject)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getOrganizationIncidentAging_unauthenticatedReturns401() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getOrganizationIncidentAging_developerRoleReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenDev)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getOrganizationIncidentAging_multiOrgUserSeesOnlySelectedOrg() throws Exception {
        createTestData();

        // adminUser is member of both orgA and orgB
        // Query orgA - should see only orgA data (3 OPEN)
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(3));

        // Query orgB - should see only orgB data (1 OPEN)
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgB.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(1));
    }

    @Test
    void getOrganizationIncidentAging_validDateRange() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(2));
    }

    @Test
    void getOrganizationIncidentAging_onlyStartDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void getOrganizationIncidentAging_startDateAfterEndDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("startDate must not be after endDate"));
    }

    @Test
    void getOrganizationIncidentAging_noDateParameters() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(3));
    }

    @Test
    void getOrganizationIncidentAging_emptyOrganizationReturnsZeroMetrics() throws Exception {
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

        mockMvc.perform(get("/api/v1/dashboard/organization/" + emptyOrg.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(0))
                .andExpect(jsonPath("$.data.oldestUnresolvedAgeDays").value(0))
                .andExpect(jsonPath("$.data.averageUnresolvedAgeDays").value(0.0));
    }

    @Test
    void getOrganizationIncidentAging_organizationIncludesAllProjects() throws Exception {
        // First create base test data (incidents in projectA and projectB)
        createTestData();

        // Create a new project in orgA that userA is NOT a member of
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

        // Create incident in projectC (userA is not a project member but is org member)
        createIncident("Incident C", IncidentSeverity.P2_HIGH, IncidentStatus.OPEN, vulnC, LocalDateTime.of(2026, 1, 20, 10, 0));

        // User A queries orgA - should see all projects in orgA (projectA 3 OPEN + projectC 1 OPEN = 4 incidents)
        mockMvc.perform(get("/api/v1/dashboard/organization/" + orgA.getId() + "/incident-aging")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalUnresolvedIncidents").value(4));
    }
}