package com.secureflow.secureflow_backend.organization.controller;

import com.secureflow.secureflow_backend.auth.security.JwtService;
import java.util.List;
import java.util.stream.Collectors;
import com.secureflow.secureflow_backend.auth.security.SecurityUser;
import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.organization.dto.OrganizationResponse;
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
class OrganizationControllerSecurityIntegrationTest {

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

    private User user1;
    private User user2;
    private Organization org1;
    private Organization org2;
    private String tokenUser1;
    private String tokenUser2;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();
        // Clean up
        membershipRepository.deleteAll();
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

        // Create memberships: user1 is OWNER of org1, user2 is OWNER of org2
        membershipRepository.save(OrganizationMembership.builder()
                .user(user1)
                .organization(org1)
                .role(OrganizationRole.OWNER)
                .build());

        membershipRepository.save(OrganizationMembership.builder()
                .user(user2)
                .organization(org2)
                .role(OrganizationRole.OWNER)
                .build());

        // Generate tokens
        tokenUser1 = jwtUtil.generateToken(user1.getId(), user1.getEmail(), user1.getRole());
        tokenUser2 = jwtUtil.generateToken(user2.getId(), user2.getEmail(), user2.getRole());
    }

    @Test
    void getAllOrganizations_whenAuthenticated_returnsOnlyUserOrganizations() throws Exception {
        mockMvc.perform(get("/api/v1/organizations")
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data").isArray())
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].name").value("Organization One"));
    }

    @Test
    void getAllOrganizations_whenNotAuthenticated_returns401() throws Exception {
        mockMvc.perform(get("/api/v1/organizations")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void getOrganizationById_whenMember_returnsOrganization() throws Exception {
        mockMvc.perform(get("/api/v1/organizations/{id}", org1.getId())
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.name").value("Organization One"));
    }

    @Test
    void getOrganizationById_whenNotMember_returns403() throws Exception {
        // user2 is not a member of org1
        mockMvc.perform(get("/api/v1/organizations/{id}", org1.getId())
                        .header("Authorization", "Bearer " + tokenUser2)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getOrganizationById_whenNotAuthenticated_returns401() throws Exception {
        mockMvc.perform(get("/api/v1/organizations/{id}", org1.getId())
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void createOrganization_whenAuthenticated_createsOrganizationAndMembership() throws Exception {
        String requestBody = """
                {
                    "name": "New Organization",
                    "email": "new@test.com",
                    "industry": "Technology",
                    "phone": "1234567890",
                    "website": "https://new.com",
                    "address": "123 Test St"
                }
                """;

        String response = mockMvc.perform(post("/api/v1/organizations")
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andReturn().getResponse().getContentAsString();
        System.out.println("Response: " + response);
        mockMvc.perform(post("/api/v1/organizations")
                        .header("Authorization", "Bearer " + tokenUser1)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.name").value("New Organization"));

        // Verify user1 is now OWNER of the new organization
        Organization newOrg = organizationRepository.findAll().stream()
                .filter(o -> o.getName().equals("New Organization"))
                .findFirst()
                .orElseThrow();
        boolean isOwner = membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(
                user1.getId(), newOrg.getId(), List.of(OrganizationRole.OWNER)
        ).isPresent();
        assert isOwner : "Creator should be OWNER of new organization";
    }

    @Test
    void createOrganization_whenNotAuthenticated_returns401() throws Exception {
        String requestBody = """
                {
                    "name": "New Organization",
                    "email": "new@test.com"
                }
                """;

        mockMvc.perform(post("/api/v1/organizations")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isUnauthorized());
    }
}