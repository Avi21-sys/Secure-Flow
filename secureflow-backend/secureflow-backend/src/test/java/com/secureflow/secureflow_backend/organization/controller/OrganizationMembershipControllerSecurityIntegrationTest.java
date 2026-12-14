package com.secureflow.secureflow_backend.organization.controller;

import com.secureflow.secureflow_backend.auth.security.JwtService;
import com.secureflow.secureflow_backend.auth.security.SecurityUser;
import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.dto.OrganizationMembershipResponse;
import com.secureflow.secureflow_backend.organization.dto.UpdateOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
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
class OrganizationMembershipControllerSecurityIntegrationTest {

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
    private OrganizationMembershipRepository membershipRepository;

    private User ownerUser;
    private User adminUser;
    private User memberUser;
    private User outsiderUser;
    private Organization org1;
    private String tokenOwner;
    private String tokenAdmin;
    private String tokenMember;
    private String tokenOutsider;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        membershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        // Create users
        ownerUser = createUser("owner@test.com", "Owner User");
        adminUser = createUser("admin@test.com", "Admin User");
        memberUser = createUser("member@test.com", "Member User");
        outsiderUser = createUser("outsider@test.com", "Outsider User");

        // Create organization
        org1 = Organization.builder()
                .name("Test Organization")
                .email("org1@test.com")
                .build();
        org1 = organizationRepository.save(org1);

        // Create memberships
        membershipRepository.save(OrganizationMembership.builder()
                .user(ownerUser)
                .organization(org1)
                .role(OrganizationRole.OWNER)
                .build());

        membershipRepository.save(OrganizationMembership.builder()
                .user(adminUser)
                .organization(org1)
                .role(OrganizationRole.ADMIN)
                .build());

        membershipRepository.save(OrganizationMembership.builder()
                .user(memberUser)
                .organization(org1)
                .role(OrganizationRole.MEMBER)
                .build());

        // Generate tokens
        tokenOwner = jwtUtil.generateToken(ownerUser.getId(), ownerUser.getEmail(), ownerUser.getRole());
        tokenAdmin = jwtUtil.generateToken(adminUser.getId(), adminUser.getEmail(), adminUser.getRole());
        tokenMember = jwtUtil.generateToken(memberUser.getId(), memberUser.getEmail(), memberUser.getRole());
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

        String requestBody = """
                {
                    "userId": %d,
                    "role": "MEMBER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/organizations/{organizationId}/members", org1.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.userEmail").value("newmember@test.com"));
    }

    @Test
    void addMember_whenAdmin_succeeds() throws Exception {
        User newUser = createUser("newmember2@test.com", "New Member 2");

        String requestBody = """
                {
                    "userId": %d,
                    "role": "MEMBER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/organizations/{organizationId}/members", org1.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk());
    }

    @Test
    void addMember_whenMember_returns403() throws Exception {
        User newUser = createUser("newmember3@test.com", "New Member 3");

        String requestBody = """
                {
                    "userId": %d,
                    "role": "MEMBER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/organizations/{organizationId}/members", org1.getId())
                        .header("Authorization", "Bearer " + tokenMember)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void addMember_whenOutsider_returns403() throws Exception {
        User newUser = createUser("newmember4@test.com", "New Member 4");

        String requestBody = """
                {
                    "userId": %d,
                    "role": "MEMBER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/organizations/{organizationId}/members", org1.getId())
                        .header("Authorization", "Bearer " + tokenOutsider)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void getMembers_whenMember_succeeds() throws Exception {
        mockMvc.perform(get("/api/v1/organizations/{organizationId}/members", org1.getId())
                        .header("Authorization", "Bearer " + tokenMember)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(3));
    }

    @Test
    void getMembers_whenOutsider_returns403() throws Exception {
        mockMvc.perform(get("/api/v1/organizations/{organizationId}/members", org1.getId())
                        .header("Authorization", "Bearer " + tokenOutsider)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getMyMembership_whenMember_returnsOwnMembership() throws Exception {
        mockMvc.perform(get("/api/v1/organizations/{organizationId}/members/me", org1.getId())
                        .header("Authorization", "Bearer " + tokenMember)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.userEmail").value("member@test.com"))
                .andExpect(jsonPath("$.data.role").value("MEMBER"));
    }

    @Test
    void updateMember_whenOwner_succeeds() throws Exception {
        String requestBody = """
                {
                    "role": "ADMIN"
                }
                """;

        mockMvc.perform(put("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), memberUser.getId())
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

        mockMvc.perform(put("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), memberUser.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void updateMember_whenMember_returns403() throws Exception {
        String requestBody = """
                {
                    "role": "ADMIN"
                }
                """;

        mockMvc.perform(put("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), memberUser.getId())
                        .header("Authorization", "Bearer " + tokenMember)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isForbidden());
    }

    @Test
    void removeMember_whenOwnerCanRemoveMember_succeeds() throws Exception {
        mockMvc.perform(delete("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), memberUser.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void removeMember_whenAdminCanRemoveMember_succeeds() throws Exception {
        mockMvc.perform(delete("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), memberUser.getId())
                        .header("Authorization", "Bearer " + tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void removeMember_whenMemberCanRemoveSelf_succeeds() throws Exception {
        mockMvc.perform(delete("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), memberUser.getId())
                        .header("Authorization", "Bearer " + tokenMember)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void removeMember_whenMemberCannotRemoveOthers_returns403() throws Exception {
        mockMvc.perform(delete("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), adminUser.getId())
                        .header("Authorization", "Bearer " + tokenMember)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void removeMember_whenOutsider_returns403() throws Exception {
        mockMvc.perform(delete("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), memberUser.getId())
                        .header("Authorization", "Bearer " + tokenOutsider)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void removeMember_cannotRemoveLastOwner_returns403() throws Exception {
        // Try to remove the only owner
        mockMvc.perform(delete("/api/v1/organizations/{organizationId}/members/{userId}", org1.getId(), ownerUser.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }
}