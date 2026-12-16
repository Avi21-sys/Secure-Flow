package com.secureflow.secureflow_backend.audit.controller;

import com.secureflow.secureflow_backend.audit.entity.AuditAction;
import com.secureflow.secureflow_backend.audit.entity.AuditLog;
import com.secureflow.secureflow_backend.audit.repository.AuditRepository;
import com.secureflow.secureflow_backend.config.TestJwtUtil;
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
class AuditControllerSecurityIntegrationTest {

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
    private AuditRepository auditRepository;

    private User userA;
    private User userB;
    private Organization orgA;
    private Organization orgB;
    private AuditLog auditA;
    private String tokenUserA;
    private String tokenUserB;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();

        auditRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        userA = userRepository.save(User.builder().name("User A").email("usera@test.com").password("pwd").role(Role.ANALYST).enabled(true).build());
        userB = userRepository.save(User.builder().name("User B").email("userb@test.com").password("pwd").role(Role.ANALYST).enabled(true).build());

        orgA = organizationRepository.save(Organization.builder().name("Org A").email("orga@test.com").build());
        orgB = organizationRepository.save(Organization.builder().name("Org B").email("orgb@test.com").build());

        orgMembershipRepository.save(OrganizationMembership.builder().user(userA).organization(orgA).role(OrganizationRole.MEMBER).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(userB).organization(orgB).role(OrganizationRole.MEMBER).build());

        auditA = auditRepository.save(AuditLog.builder()
                .action(AuditAction.CREATE)
                .user(userA)
                .entityName("TestEntity")
                .entityId(1L)
                .description("Test description")
                .build());

        tokenUserA = jwtUtil.generateToken(userA.getId(), userA.getEmail(), userA.getRole());
        tokenUserB = jwtUtil.generateToken(userB.getId(), userB.getEmail(), userB.getRole());
    }

    @Test
    void getAllAudits_crossOrgAccess_returnsOnlyAuthorized() throws Exception {
        // User B (Org B) calls getAllAudits - should not see Org A's audit logs
        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(0));
    }

    @Test
    void getAllAudits_authorizedOrgMember_returnsLogs() throws Exception {
        // User A (Org A) calls getAllAudits - should see their org's audit logs
        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1));
    }

    @Test
    void getAuditLogsPage_crossOrgAccess_returnsOnlyAuthorized() throws Exception {
        // User B (Org B) calls getAuditLogs page - should not see Org A's audit logs
        mockMvc.perform(get("/api/v1/audits/page")
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalElements").value(0));
    }

    @Test
    void getAuditLogsPage_authorizedOrgMember_returnsLogs() throws Exception {
        // User A (Org A) calls getAuditLogs page - should see their org's audit logs
        mockMvc.perform(get("/api/v1/audits/page")
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalElements").value(1));
    }
}
