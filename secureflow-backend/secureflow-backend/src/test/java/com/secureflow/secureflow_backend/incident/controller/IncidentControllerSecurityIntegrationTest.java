package com.secureflow.secureflow_backend.incident.controller;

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
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class IncidentControllerSecurityIntegrationTest {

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

    private User userA;
    private User userB;
    private Organization orgA;
    private Organization orgB;
    private Project projectA;
    private Project projectB;
    private Incident incidentA;
    private String tokenUserA;
    private String tokenUserB;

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

        // Users
        userA = userRepository.save(User.builder().name("User A").email("usera@test.com").password("pwd").role(Role.DEVELOPER).enabled(true).build());
        userB = userRepository.save(User.builder().name("User B").email("userb@test.com").password("pwd").role(Role.DEVELOPER).enabled(true).build());

        // Orgs
        orgA = organizationRepository.save(Organization.builder().name("Org A").email("orga@test.com").build());
        orgB = organizationRepository.save(Organization.builder().name("Org B").email("orgb@test.com").build());

        // Org memberships
        orgMembershipRepository.save(OrganizationMembership.builder().user(userA).organization(orgA).role(OrganizationRole.MEMBER).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(userB).organization(orgB).role(OrganizationRole.MEMBER).build());

        // Projects
        projectA = projectRepository.save(Project.builder().name("Proj A").description("D").applicationUrl("https://a.test").organization(orgA).build());
        projectB = projectRepository.save(Project.builder().name("Proj B").description("D").applicationUrl("https://b.test").organization(orgB).build());

        // Project memberships
        projectMembershipRepository.save(ProjectMembership.builder().user(userA).project(projectA).role(ProjectRole.DEVELOPER).build());
        projectMembershipRepository.save(ProjectMembership.builder().user(userB).project(projectB).role(ProjectRole.DEVELOPER).build());

        // Vulnerability
        Vulnerability vulnA = vulnerabilityRepository.save(Vulnerability.builder()
                .title("Vuln A")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectA)
                .build());

        // Incident
        incidentA = incidentRepository.save(Incident.builder()
                .title("Incident A")
                .description("Description")
                .severity(IncidentSeverity.P1_CRITICAL)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnA)
                .build());

        tokenUserA = jwtUtil.generateToken(userA.getId(), userA.getEmail(), userA.getRole());
        tokenUserB = jwtUtil.generateToken(userB.getId(), userB.getEmail(), userB.getRole());
    }

    @Test
    void getIncidentById_crossProjectAccess_returns403() throws Exception {
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentA.getId())
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getAllIncidents_crossProjectIsolation_onlyReturnsOwnProjectIncidents() throws Exception {
        // Create a vulnerability in Project B
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);

        // Create an incident in Project B
        Incident incidentB = Incident.builder()
                .title("Incident B")
                .description("Description B")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnB)
                .build();
        incidentRepository.save(incidentB);

        // User A should only see Project A's incident
        mockMvc.perform(get("/api/v1/incidents")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].title").value("Incident A"));

        // User B should only see Project B's incident
        mockMvc.perform(get("/api/v1/incidents")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].title").value("Incident B"));
    }

    @Test
    void getIncidentsByVulnerability_crossProjectAccess_returns403() throws Exception {
        // Create a vulnerability in Project B
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);

        // User A (Project A) cannot access incidents for Project B's vulnerability
        mockMvc.perform(get("/api/v1/incidents/vulnerability/{vulnerabilityId}", vulnB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminCannotAccessOtherProjectIncidents() throws Exception {
        // Create admin user in Project A only
        User adminA = User.builder()
                .name("Admin A")
                .email("admina@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        adminA = userRepository.save(adminA);
        projectMembershipRepository.save(ProjectMembership.builder()
                .user(adminA)
                .project(projectA)
                .role(ProjectRole.DEVELOPER)
                .build());
        String tokenAdminA = jwtUtil.generateToken(adminA.getId(), adminA.getEmail(), adminA.getRole());

        // Create a vulnerability in Project B
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);

        // Create an incident in Project B
        Incident incidentB = Incident.builder()
                .title("Incident B")
                .description("Description B")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnB)
                .build();
        incidentRepository.save(incidentB);

        // Admin (in Project A only) cannot access Project B's incident
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentB.getId())
                        .header("Authorization", "Bearer " + tokenAdminA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void analystCannotAccessOtherProjectIncidents() throws Exception {
        // User A (ANALYST in Project A) - but role is DEVELOPER in test, let's add ANALYST user
        User analystA = User.builder()
                .name("Analyst A")
                .email("analysta@test.com")
                .password("password")
                .role(Role.ANALYST)
                .enabled(true)
                .build();
        analystA = userRepository.save(analystA);
        projectMembershipRepository.save(ProjectMembership.builder()
                .user(analystA)
                .project(projectA)
                .role(ProjectRole.DEVELOPER)
                .build());
        String tokenAnalystA = jwtUtil.generateToken(analystA.getId(), analystA.getEmail(), analystA.getRole());

        // Create a vulnerability in Project B
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);

        // Create an incident in Project B
        Incident incidentB = Incident.builder()
                .title("Incident B")
                .description("Description B")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnB)
                .build();
        incidentRepository.save(incidentB);

        // Analyst (in Project A only) cannot access Project B's incident
        mockMvc.perform(get("/api/v1/incidents/{id}", incidentB.getId())
                        .header("Authorization", "Bearer " + tokenAnalystA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void createIncident_crossProject_returns403() throws Exception {
        // Create a vulnerability in Project B
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);

        // User A (Project A) tries to create incident for Project B's vulnerability
        String requestBody = """
                {
                    "title": "Cross Project Incident",
                    "description": "Attempting to create in Project B",
                    "severity": "P1_CRITICAL",
                    "vulnerabilityId": %d
                }
                """.formatted(vulnB.getId());

        mockMvc.perform(post("/api/v1/incidents")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void updateIncident_crossProjectAccess_returns403() throws Exception {
        // Create a vulnerability in Project B
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);

        // Create an incident in Project B
        Incident incidentB = Incident.builder()
                .title("Incident B")
                .description("Description B")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnB)
                .build();
        incidentB = incidentRepository.save(incidentB);

        // User A (Project A) tries to update Project B's incident
        String requestBody = """
                {
                    "status": "IN_PROGRESS"
                }
                """;

        mockMvc.perform(put("/api/v1/incidents/{id}", incidentB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void deleteIncident_crossProjectAccess_returns403() throws Exception {
        // Create a vulnerability in Project B
        Vulnerability vulnB = Vulnerability.builder()
                .title("Vuln B")
                .description("Desc")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .cvssScore(7.5)
                .project(projectB)
                .build();
        vulnB = vulnerabilityRepository.save(vulnB);

        // Create an incident in Project B
        Incident incidentB = Incident.builder()
                .title("Incident B")
                .description("Description B")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnB)
                .build();
        incidentB = incidentRepository.save(incidentB);

        // User A (Project A) tries to delete Project B's incident
        mockMvc.perform(delete("/api/v1/incidents/{id}", incidentB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }
}
