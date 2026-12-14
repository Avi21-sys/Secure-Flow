package com.secureflow.secureflow_backend.project.controller;

import com.secureflow.secureflow_backend.auth.security.JwtService;
import com.secureflow.secureflow_backend.auth.security.SecurityUser;
import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.project.dto.AddProjectMemberRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectMembershipResponse;
import com.secureflow.secureflow_backend.project.dto.UpdateProjectMemberRequest;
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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class ProjectMembershipControllerSecurityIntegrationTest {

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

    private User ownerUser;
    private User adminUser;
    private User developerUser;
    private User viewerUser;
    private User outsiderUser;
    private Organization org1;
    private Project project1;
    private String tokenOwner;
    private String tokenAdmin;
    private String tokenDeveloper;
    private String tokenViewer;
    private String tokenOutsider;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        projectMembershipRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        projectRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        // Create users
        ownerUser = createUser("owner@test.com", "Owner User");
        adminUser = createUser("admin@test.com", "Admin User");
        developerUser = createUser("developer@test.com", "Developer User");
        viewerUser = createUser("viewer@test.com", "Viewer User");
        outsiderUser = createUser("outsider@test.com", "Outsider User");

        // Create organization
        org1 = Organization.builder()
                .name("Test Organization")
                .email("org1@test.com")
                .build();
        org1 = organizationRepository.save(org1);

        // Create project
        project1 = Project.builder()
                .name("Test Project")
                .description("Test Project Description")
                .applicationUrl("https://project1.test")
                .organization(org1)
                .build();
        project1 = projectRepository.save(project1);

        // Create org memberships (all users are members of org1)
        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(ownerUser)
                .organization(org1)
                .role(OrganizationRole.OWNER)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(adminUser)
                .organization(org1)
                .role(OrganizationRole.ADMIN)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(developerUser)
                .organization(org1)
                .role(OrganizationRole.MEMBER)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(viewerUser)
                .organization(org1)
                .role(OrganizationRole.MEMBER)
                .build());

        // Create project memberships
        projectMembershipRepository.save(ProjectMembership.builder()
                .user(ownerUser)
                .project(project1)
                .role(ProjectRole.OWNER)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(adminUser)
                .project(project1)
                .role(ProjectRole.ADMIN)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(developerUser)
                .project(project1)
                .role(ProjectRole.DEVELOPER)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(viewerUser)
                .project(project1)
                .role(ProjectRole.VIEWER)
                .build());

        // Generate tokens
        tokenOwner = jwtUtil.generateToken(ownerUser.getId(), ownerUser.getEmail(), ownerUser.getRole());
        tokenAdmin = jwtUtil.generateToken(adminUser.getId(), adminUser.getEmail(), adminUser.getRole());
        tokenDeveloper = jwtUtil.generateToken(developerUser.getId(), developerUser.getEmail(), developerUser.getRole());
        tokenViewer = jwtUtil.generateToken(viewerUser.getId(), viewerUser.getEmail(), viewerUser.getRole());
        tokenOutsider = jwtUtil.generateToken(outsiderUser.getId(), outsiderUser.getEmail(), outsiderUser.getRole());
    }

    private User createUser(String email, String name) {
        User user = User.builder()
                .name(name)
                .email(email)
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();
        return userRepository.save(user);
    }

    @Test
    void addMember_whenOwner_succeeds() throws Exception {
        User newUser = createUser("newmember@test.com", "New Member");

        // First add to org
        orgMembershipRepository.save(new com.secureflow.secureflow_backend.organization.entity.OrganizationMembership(
                null, newUser, org1, com.secureflow.secureflow_backend.organization.entity.OrganizationRole.MEMBER, null
        ));

        String requestBody = """
                {
                    "userId": %d,
                    "role": "DEVELOPER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/projects/{projectId}/members", project1.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.userEmail").value("newmember@test.com"))
                .andExpect(jsonPath("$.data.role").value("DEVELOPER"));
    }

    @Test
    void addMember_whenAdmin_succeeds() throws Exception {
        User newUser = createUser("newmember2@test.com", "New Member 2");

        orgMembershipRepository.save(new com.secureflow.secureflow_backend.organization.entity.OrganizationMembership(
                null, newUser, org1, com.secureflow.secureflow_backend.organization.entity.OrganizationRole.MEMBER, null
        ));

        String requestBody = """
                {
                    "userId": %d,
                    "role": "DEVELOPER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/projects/{projectId}/members", project1.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk());
    }

    @Test
    void addMember_whenDeveloperCannotAdd_returns403() throws Exception {
        User newUser = createUser("newmember3@test.com", "New Member 3");

        orgMembershipRepository.save(new com.secureflow.secureflow_backend.organization.entity.OrganizationMembership(
                null, newUser, org1, com.secureflow.secureflow_backend.organization.entity.OrganizationRole.MEMBER, null
        ));

        String requestBody = """
                {
                    "userId": %d,
                    "role": "DEVELOPER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/projects/{projectId}/members", project1.getId())
                        .header("Authorization", "Bearer " + tokenDeveloper)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void addMember_whenAdminCannotGrantOwner_returns403() throws Exception {
        User newUser = createUser("newmember4@test.com", "New Member 4");

        orgMembershipRepository.save(new com.secureflow.secureflow_backend.organization.entity.OrganizationMembership(
                null, newUser, org1, com.secureflow.secureflow_backend.organization.entity.OrganizationRole.MEMBER, null
        ));

        String requestBody = """
                {
                    "userId": %d,
                    "role": "OWNER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/projects/{projectId}/members", project1.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void getMembers_whenMember_succeeds() throws Exception {
        mockMvc.perform(get("/api/v1/projects/{projectId}/members", project1.getId())
                        .header("Authorization", "Bearer " + tokenDeveloper)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(4));
    }

    @Test
    void getMembers_whenOutsider_returns403() throws Exception {
        mockMvc.perform(get("/api/v1/projects/{projectId}/members", project1.getId())
                        .header("Authorization", "Bearer " + tokenOutsider)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getMyMembership_whenMember_returnsOwnMembership() throws Exception {
        mockMvc.perform(get("/api/v1/projects/{projectId}/members/me", project1.getId())
                        .header("Authorization", "Bearer " + tokenViewer)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.userEmail").value("viewer@test.com"))
                .andExpect(jsonPath("$.data.role").value("VIEWER"));
    }

    @Test
    void updateMember_whenOwner_succeeds() throws Exception {
        String requestBody = """
                {
                    "role": "ADMIN"
                }
                """;

        mockMvc.perform(put("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), developerUser.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.role").value("ADMIN"));
    }

    @Test
    void updateMember_whenAdminCannotGrantOwner_returns403() throws Exception {
        String requestBody = """
                {
                    "role": "OWNER"
                }
                """;

        mockMvc.perform(put("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), developerUser.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void updateMember_whenDeveloper_returns403() throws Exception {
        String requestBody = """
                {
                    "role": "ADMIN"
                }
                """;

        mockMvc.perform(put("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), viewerUser.getId())
                        .header("Authorization", "Bearer " + tokenDeveloper)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void removeMember_whenOwnerCanRemoveDeveloper_succeeds() throws Exception {
        mockMvc.perform(delete("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), developerUser.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void removeMember_whenAdminCanRemoveDeveloper_succeeds() throws Exception {
        mockMvc.perform(delete("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), developerUser.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void removeMember_whenDeveloperCanRemoveSelf_succeeds() throws Exception {
        mockMvc.perform(delete("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), developerUser.getId())
                        .header("Authorization", "Bearer " + tokenDeveloper)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void removeMember_whenDeveloperCannotRemoveOthers_returns403() throws Exception {
        mockMvc.perform(delete("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), adminUser.getId())
                        .header("Authorization", "Bearer " + tokenDeveloper)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void removeMember_whenOutsider_returns403() throws Exception {
        mockMvc.perform(delete("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), developerUser.getId())
                        .header("Authorization", "Bearer " + tokenOutsider)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void removeMember_cannotRemoveLastOwner_returns403() throws Exception {
        // Try to remove the only owner
        mockMvc.perform(delete("/api/v1/projects/{projectId}/members/{userId}", project1.getId(), ownerUser.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }
}