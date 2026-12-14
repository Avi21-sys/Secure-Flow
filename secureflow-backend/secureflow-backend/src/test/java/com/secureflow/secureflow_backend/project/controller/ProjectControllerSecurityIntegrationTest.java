package com.secureflow.secureflow_backend.project.controller;

import com.secureflow.secureflow_backend.auth.security.JwtService;
import com.secureflow.secureflow_backend.auth.security.SecurityUser;
import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.project.dto.ProjectResponse;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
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

import java.util.List;
import java.util.stream.Collectors;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class ProjectControllerSecurityIntegrationTest {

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

    private User user1;
    private User user2;
    private Organization org1;
    private Organization org2;
    private Project project1;
    private Project project2;
    private String tokenUser1;
    private String tokenUser2;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        // Clean up
        projectMembershipRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        projectRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        // Create users
        user1 = User.builder()
                .name("User One")
                .email("user1@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();
        user1 = userRepository.save(user1);

        user2 = User.builder()
                .name("User Two")
                .email("user2@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();
        user2 = userRepository.save(user2);

        // Create organizations
        org1 = Organization.builder()
                .name("Organization One")
                .email("org1@test.com")
                .build();
        org1 = organizationRepository.save(org1);

        org2 = Organization.builder()
                .name("Organization Two")
                .email("org2@test.com")
                .build();
        org2 = organizationRepository.save(org2);

        // Create org memberships: user1 is OWNER of org1, user2 is OWNER of org2
        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(user1)
                .organization(org1)
                .role(OrganizationRole.OWNER)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(user2)
                .organization(org2)
                .role(OrganizationRole.OWNER)
                .build());

        // Create projects
        project1 = Project.builder()
                .name("Project One")
                .description("Description One")
                .applicationUrl("https://project1.test")
                .organization(org1)
                .build();
        project1 = projectRepository.save(project1);

        project2 = Project.builder()
                .name("Project Two")
                .description("Description Two")
                .applicationUrl("https://project2.test")
                .organization(org2)
                .build();
        project2 = projectRepository.save(project2);

        // Create project memberships: user1 is OWNER of project1, user2 is OWNER of project2
        projectMembershipRepository.save(ProjectMembership.builder()
                .user(user1)
                .project(project1)
                .role(ProjectRole.OWNER)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(user2)
                .project(project2)
                .role(ProjectRole.OWNER)
                .build());

        // Generate tokens
        tokenUser1 = jwtUtil.generateToken(user1.getId(), user1.getEmail(), user1.getRole());
        tokenUser2 = jwtUtil.generateToken(user2.getId(), user2.getEmail(), user2.getRole());
    }

    @Test
    void getAllProjects_whenAuthenticated_returnsOnlyUserProjects() throws Exception {
        mockMvc.perform(get("/api/v1/projects")
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data").isArray())
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].name").value("Project One"));
    }

    @Test
    void getAllProjects_whenNotAuthenticated_returns401() throws Exception {
        mockMvc.perform(get("/api/v1/projects")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getProjectById_whenMember_returnsProject() throws Exception {
        mockMvc.perform(get("/api/v1/projects/{id}", project1.getId())
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.name").value("Project One"));
    }

    @Test
    void getProjectById_whenNotMember_returns403() throws Exception {
        // user2 is not a member of project1
        mockMvc.perform(get("/api/v1/projects/{id}", project1.getId())
                        .header("Authorization", "Bearer " + tokenUser2)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getProjectById_whenNotAuthenticated_returns401() throws Exception {
        mockMvc.perform(get("/api/v1/projects/{id}", project1.getId())
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getProjectsByOrganization_whenOrgMember_returnsProjects() throws Exception {
        mockMvc.perform(get("/api/v1/projects/organization/{organizationId}", org1.getId())
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data").isArray())
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].name").value("Project One"));
    }

    @Test
    void getProjectsByOrganization_whenNotOrgMember_returns403() throws Exception {
        // user2 is not a member of org1
        mockMvc.perform(get("/api/v1/projects/organization/{organizationId}", org1.getId())
                        .header("Authorization", "Bearer " + tokenUser2)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getProjectsByOrganization_whenNotAuthenticated_returns401() throws Exception {
        mockMvc.perform(get("/api/v1/projects/organization/{organizationId}", org1.getId())
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void createProject_whenOrgMember_createsProjectAndMembership() throws Exception {
        String requestBody = """
                {
                    "name": "New Project",
                    "description": "New project description",
                    "applicationUrl": "https://newproject.test",
                    "organizationId": %d
                }
                """.formatted(org1.getId());

        mockMvc.perform(post("/api/v1/projects")
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.name").value("New Project"))
                .andExpect(jsonPath("$.data.organizationId").value(org1.getId().intValue()));

        // Verify user1 is now OWNER of the new project
        Project newProject = projectRepository.findAll().stream()
                .filter(p -> p.getName().equals("New Project"))
                .findFirst()
                .orElseThrow();
        boolean isOwner = projectMembershipRepository.findByUserIdAndProjectIdAndRoleIn(
                user1.getId(), newProject.getId(), List.of(ProjectRole.OWNER)
        ).isPresent();
        assert isOwner : "Creator should be OWNER of new project";
    }

    @Test
    void createProject_whenNotOrgMember_returns403() throws Exception {
        String requestBody = """
                {
                    "name": "New Project",
                    "description": "New project description",
                    "applicationUrl": "https://newproject.test",
                    "organizationId": %d
                }
                """.formatted(org1.getId());

        // user2 is not a member of org1
        mockMvc.perform(post("/api/v1/projects")
                        .header("Authorization", "Bearer " + tokenUser2)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void createProject_whenNotAuthenticated_returns401() throws Exception {
        String requestBody = """
                {
                    "name": "New Project",
                    "description": "New project description",
                    "applicationUrl": "https://newproject.test",
                    "organizationId": %d
                }
                """.formatted(org1.getId());

        mockMvc.perform(post("/api/v1/projects")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isUnauthorized());
    }
}