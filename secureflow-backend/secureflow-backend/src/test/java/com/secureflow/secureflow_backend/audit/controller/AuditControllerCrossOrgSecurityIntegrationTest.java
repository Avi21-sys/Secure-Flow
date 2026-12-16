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
class AuditControllerCrossOrgSecurityIntegrationTest {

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

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();

        // Clean up within the test transaction (will be rolled back)
        auditRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();
    }

    // Helper to create base test data within the test transaction
    private TestData createTestData() {
        // Create base users and orgs
        User userOrgA = userRepository.save(User.builder().name("User Org A").email("usera@test.com").password("pwd").role(Role.ANALYST).enabled(true).build());
        User userOrgB = userRepository.save(User.builder().name("User Org B").email("userb@test.com").password("pwd").role(Role.ANALYST).enabled(true).build());
        User userMulti = userRepository.save(User.builder().name("Multi Org User").email("multi@test.com").password("pwd").role(Role.MANAGER).enabled(true).build());
        User userNoOrg = userRepository.save(User.builder().name("No Org User").email("noorg@test.com").password("pwd").role(Role.ADMIN).enabled(true).build());
        User userAdmin = userRepository.save(User.builder().name("Admin User").email("admin@test.com").password("pwd").role(Role.ADMIN).enabled(true).build());

        Organization orgA = organizationRepository.save(Organization.builder().name("Org A").email("orga@test.com").build());
        Organization orgB = organizationRepository.save(Organization.builder().name("Org B").email("orgb@test.com").build());

        orgMembershipRepository.save(OrganizationMembership.builder().user(userOrgA).organization(orgA).role(OrganizationRole.MEMBER).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(userOrgB).organization(orgB).role(OrganizationRole.MEMBER).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(userMulti).organization(orgA).role(OrganizationRole.MEMBER).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(userMulti).organization(orgB).role(OrganizationRole.MEMBER).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(userAdmin).organization(orgA).role(OrganizationRole.ADMIN).build());

        // Create audit logs
        auditRepository.save(AuditLog.builder()
                .action(AuditAction.CREATE)
                .user(userOrgA)
                .entityName("VULNERABILITY")
                .entityId(1L)
                .description("Org A audit")
                .build());
        auditRepository.save(AuditLog.builder()
                .action(AuditAction.CREATE)
                .user(userOrgB)
                .entityName("INCIDENT")
                .entityId(2L)
                .description("Org B audit")
                .build());
        auditRepository.save(AuditLog.builder()
                .action(AuditAction.UPDATE)
                .user(userMulti)
                .entityName("PROJECT")
                .entityId(3L)
                .description("Multi user audit in Org A")
                .build());

        String tokenOrgA = jwtUtil.generateToken(userOrgA.getId(), userOrgA.getEmail(), userOrgA.getRole());
        String tokenOrgB = jwtUtil.generateToken(userOrgB.getId(), userOrgB.getEmail(), userOrgB.getRole());
        String tokenMulti = jwtUtil.generateToken(userMulti.getId(), userMulti.getEmail(), userMulti.getRole());
        String tokenNoOrg = jwtUtil.generateToken(userNoOrg.getId(), userNoOrg.getEmail(), userNoOrg.getRole());
        String tokenAdmin = jwtUtil.generateToken(userAdmin.getId(), userAdmin.getEmail(), userAdmin.getRole());

        return new TestData(userOrgA, userOrgB, userMulti, userNoOrg, userAdmin,
                orgA, orgB, tokenOrgA, tokenOrgB, tokenMulti, tokenNoOrg, tokenAdmin);
    }

    private record TestData(
            User userOrgA, User userOrgB, User userMulti, User userNoOrg, User userAdmin,
            Organization orgA, Organization orgB,
            String tokenOrgA, String tokenOrgB, String tokenMulti, String tokenNoOrg, String tokenAdmin
    ) {}

    // ==================== getAllAudits() CROSS-ORG TESTS ====================

    @Test
    void getAllAudits_orgAUser_seesOnlyOrgAAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + td.tokenOrgA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(2)); // userOrgA + userMulti (both in orgA)
    }

    @Test
    void getAllAudits_orgBUser_seesOnlyOrgBAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + td.tokenOrgB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(2)); // userOrgB + userMulti (both in orgB)
    }

    @Test
    void getAllAudits_multiOrgUser_seesBothOrgAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + td.tokenMulti)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(3)); // all 3 audits
    }

    @Test
    void getAllAudits_userWithNoOrg_returnsForbidden() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + td.tokenNoOrg)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getAllAudits_adminWithOrgAccess_seesAuthorizedOrgAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + td.tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(2)); // userOrgA + userMulti (both in orgA)
    }

    // ==================== getAuditLogs/page CROSS-ORG TESTS ====================

    @Test
    void getAuditLogsPage_orgAUser_seesOnlyOrgAAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/page")
                        .header("Authorization", "Bearer " + td.tokenOrgA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalElements").value(2));
    }

    @Test
    void getAuditLogsPage_orgBUser_seesOnlyOrgBAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/page")
                        .header("Authorization", "Bearer " + td.tokenOrgB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalElements").value(2));
    }

    @Test
    void getAuditLogsPage_multiOrgUser_seesBothOrgAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/page")
                        .header("Authorization", "Bearer " + td.tokenMulti)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalElements").value(3));
    }

    @Test
    void getAuditLogsPage_userWithNoOrg_returnsEmpty() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/page")
                        .header("Authorization", "Bearer " + td.tokenNoOrg)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalElements").value(0));
    }

    // ==================== getUserAudits() CROSS-ORG TESTS ====================

    @Test
    void getUserAudits_sameOrgUser_canAccess() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/user/{userId}", td.userOrgA.getId())
                        .header("Authorization", "Bearer " + td.tokenOrgA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1));
    }

    @Test
    void getUserAudits_crossOrgUser_returnsForbidden() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/user/{userId}", td.userOrgA.getId())
                        .header("Authorization", "Bearer " + td.tokenOrgB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getUserAudits_multiOrgUser_canAccessSharedOrgUsers() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/user/{userId}", td.userOrgA.getId())
                        .header("Authorization", "Bearer " + td.tokenMulti)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1));
    }

    @Test
    void getUserAudits_adminWithSharedOrg_canAccess() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/user/{userId}", td.userOrgA.getId())
                        .header("Authorization", "Bearer " + td.tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void getUserAudits_userWithNoOrg_returnsForbidden() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/user/{userId}", td.userOrgA.getId())
                        .header("Authorization", "Bearer " + td.tokenNoOrg)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    // ==================== getEntityAudits() CROSS-ORG TESTS ====================

    @Test
    void getEntityAudits_orgAUser_seesOnlyOrgAEntityAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/entity/{entityName}", "VULNERABILITY")
                        .header("Authorization", "Bearer " + td.tokenOrgA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].entityName").value("VULNERABILITY"));
    }

    @Test
    void getEntityAudits_orgBUser_seesOnlyOrgBEntityAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/entity/{entityName}", "INCIDENT")
                        .header("Authorization", "Bearer " + td.tokenOrgB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].entityName").value("INCIDENT"));
    }

    @Test
    void getEntityAudits_multiOrgUser_seesBothOrgEntityAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/entity/{entityName}", "PROJECT")
                        .header("Authorization", "Bearer " + td.tokenMulti)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1));
    }

    @Test
    void getEntityAudits_userWithNoOrg_returnsForbidden() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/entity/{entityName}", "VULNERABILITY")
                        .header("Authorization", "Bearer " + td.tokenNoOrg)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void getEntityAudits_adminWithOrgAccess_seesAuthorizedEntityAudits() throws Exception {
        TestData td = createTestData();

        mockMvc.perform(get("/api/v1/audits/entity/{entityName}", "VULNERABILITY")
                        .header("Authorization", "Bearer " + td.tokenAdmin)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(1));
    }

    // ==================== ROLE BYPASS TESTS ====================

    @Test
    void getAllAudits_analystRole_doesNotBypassOrgIsolation() throws Exception {
        TestData td = createTestData();
        User analystB = userRepository.save(User.builder().name("Analyst B").email("analystb@test.com").password("pwd").role(Role.ANALYST).enabled(true).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(analystB).organization(td.orgB).role(OrganizationRole.MEMBER).build());
        String tokenAnalystB = jwtUtil.generateToken(analystB.getId(), analystB.getEmail(), analystB.getRole());

        // analystB in orgB sees audits from users in orgB: userOrgB + userMulti = 2 audits
        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + tokenAnalystB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(2));
    }

    @Test
    void getAllAudits_managerRole_doesNotBypassOrgIsolation() throws Exception {
        TestData td = createTestData();
        User managerB = userRepository.save(User.builder().name("Manager B").email("managerb@test.com").password("pwd").role(Role.MANAGER).enabled(true).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(managerB).organization(td.orgB).role(OrganizationRole.MEMBER).build());
        String tokenManagerB = jwtUtil.generateToken(managerB.getId(), managerB.getEmail(), managerB.getRole());

        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + tokenManagerB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(2));
    }

    @Test
    void getAllAudits_adminRole_doesNotBypassOrgIsolation() throws Exception {
        TestData td = createTestData();
        User adminB = userRepository.save(User.builder().name("Admin B").email("adminb@test.com").password("pwd").role(Role.ADMIN).enabled(true).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(adminB).organization(td.orgB).role(OrganizationRole.ADMIN).build());
        String tokenAdminB = jwtUtil.generateToken(adminB.getId(), adminB.getEmail(), adminB.getRole());

        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + tokenAdminB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(2));
    }
}