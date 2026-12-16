package com.secureflow.secureflow_backend.audit;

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
class AuditDuplicateRecordVerificationTest {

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

    private User userMulti;
    private Organization orgA;
    private Organization orgB;
    private String tokenUserMulti;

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

        userMulti = userRepository.save(User.builder().name("Multi User").email("multi@test.com").password("pwd").role(Role.ANALYST).enabled(true).build());

        orgA = organizationRepository.save(Organization.builder().name("Org A").email("orga@test.com").build());
        orgB = organizationRepository.save(Organization.builder().name("Org B").email("orgb@test.com").build());

        orgMembershipRepository.save(OrganizationMembership.builder().user(userMulti).organization(orgA).role(OrganizationRole.MEMBER).build());
        orgMembershipRepository.save(OrganizationMembership.builder().user(userMulti).organization(orgB).role(OrganizationRole.MEMBER).build());

        auditRepository.save(AuditLog.builder()
                .action(AuditAction.CREATE)
                .user(userMulti)
                .entityName("Test")
                .entityId(1L)
                .description("Audit A")
                .build());
        auditRepository.save(AuditLog.builder()
                .action(AuditAction.CREATE)
                .user(userMulti)
                .entityName("Test")
                .entityId(2L)
                .description("Audit B")
                .build());

        tokenUserMulti = jwtUtil.generateToken(userMulti.getId(), userMulti.getEmail(), userMulti.getRole());
    }

    @Test
    void getAllAudits_userWithMultipleOrgs_noDuplicates() throws Exception {
        mockMvc.perform(get("/api/v1/audits")
                        .header("Authorization", "Bearer " + tokenUserMulti)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.length()").value(2));
    }
}
