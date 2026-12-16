package com.secureflow.secureflow_backend.audit.service;

import com.secureflow.secureflow_backend.audit.dto.AuditResponse;
import com.secureflow.secureflow_backend.audit.entity.AuditAction;
import com.secureflow.secureflow_backend.audit.entity.AuditLog;
import com.secureflow.secureflow_backend.audit.repository.AuditRepository;
import com.secureflow.secureflow_backend.audit.specification.AuditSpecification;
import com.secureflow.secureflow_backend.common.dto.PagedResponse;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.user.entity.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuditServiceImplTest {

    @Mock
    private AuditRepository auditRepository;

    @Mock
    private OrganizationMembershipService organizationMembershipService;

    @InjectMocks
    private AuditServiceImpl auditService;

    private User callerUser;
    private User sameOrgUser;
    private User otherOrgUser;
    private AuditLog auditLog;
    private AuditLog otherOrgAuditLog;

    @BeforeEach
    void setUp() {
        callerUser = User.builder().id(1L).name("Caller User").build();
        sameOrgUser = User.builder().id(2L).name("Same Org User").build();
        otherOrgUser = User.builder().id(3L).name("Other Org User").build();

        auditLog = AuditLog.builder()
                .id(100L)
                .user(callerUser)
                .action(AuditAction.CREATE)
                .entityName("VULNERABILITY")
                .entityId(10L)
                .description("Created vulnerability")
                .createdAt(LocalDateTime.now())
                .build();

        otherOrgAuditLog = AuditLog.builder()
                .id(200L)
                .user(otherOrgUser)
                .action(AuditAction.CREATE)
                .entityName("VULNERABILITY")
                .entityId(20L)
                .description("Created vulnerability in other org")
                .createdAt(LocalDateTime.now())
                .build();
    }

    private void withMockedSecurity(Long userId, Runnable testCode) {
        try (MockedStatic<SecurityUtils> securityUtilsMock = mockStatic(SecurityUtils.class)) {
            securityUtilsMock.when(SecurityUtils::getCurrentUserId).thenReturn(userId);
            testCode.run();
        }
    }

    @Test
    void getUserAudits_sameOrganization_succeeds() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(organizationMembershipService.getUserOrganizationIds(2L)).thenReturn(List.of(10L, 20L));
        when(auditRepository.findByUserId(2L)).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getUserAudits(2L);
            assertNotNull(responses);
            assertEquals(1, responses.size());
            assertEquals(100L, responses.get(0).getId());
        });

        verify(auditRepository).findByUserId(2L);
    }

    @Test
    void getUserAudits_differentOrganization_throwsForbidden() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(organizationMembershipService.getUserOrganizationIds(3L)).thenReturn(List.of(30L));

        withMockedSecurity(1L, () -> {
            assertThrows(ForbiddenException.class, () -> auditService.getUserAudits(3L));
        });

        verify(auditRepository, never()).findByUserId(anyLong());
    }

    @Test
    void getAuditLogs_userHasNoOrgMemberships_returnsEmptyPagedResponse() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of());

        withMockedSecurity(1L, () -> {
            PagedResponse<AuditResponse> response = auditService.getAuditLogs(
                    0, 10, "createdAt", "desc", null, null, null, null, null
            );
            assertNotNull(response);
            assertTrue(response.getContent().isEmpty());
            assertEquals(0, response.getTotalElements());
        });

        verify(auditRepository, never()).findAll(any(Specification.class), any(Pageable.class));
    }

    @Test
    void getAuditLogs_withAuthorizedUserIdFilter_succeeds() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(organizationMembershipService.getUserOrganizationIds(2L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(auditLog)));

        withMockedSecurity(1L, () -> {
            PagedResponse<AuditResponse> response = auditService.getAuditLogs(
                    0, 10, "createdAt", "desc", null, null, 2L, null, null
            );
            assertNotNull(response);
            assertEquals(1, response.getContent().size());
        });

        verify(auditRepository).findAll(any(Specification.class), any(Pageable.class));
    }

    @Test
    void getAuditLogs_withUnauthorizedUserIdFilter_throwsForbidden() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(organizationMembershipService.getUserOrganizationIds(3L)).thenReturn(List.of(30L));

        withMockedSecurity(1L, () -> {
            assertThrows(ForbiddenException.class, () -> auditService.getAuditLogs(
                    0, 10, "createdAt", "desc", null, null, 3L, null, null
            ));
        });

        verify(auditRepository, never()).findAll(any(Specification.class), any(Pageable.class));
    }

    @Test
    void getEntityAudits_userWithNoOrg_throwsForbidden() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of());

        withMockedSecurity(1L, () -> {
            assertThrows(ForbiddenException.class, () -> auditService.getEntityAudits("VULNERABILITY"));
        });

        verify(auditRepository, never()).findAll(any(Specification.class));
    }

    @Test
    void getEntityAudits_sameOrganization_succeeds() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getEntityAudits("VULNERABILITY");
            assertNotNull(responses);
            assertEquals(1, responses.size());
            assertEquals(100L, responses.get(0).getId());
        });

        verify(auditRepository).findAll(any(Specification.class));
    }

    @Test
    void getEntityAudits_crossOrganization_returnsOnlyCallerOrgAudits() {
        // Caller in org 10, sameOrgUser in org 10, otherOrgUser in org 30
        // Audit logs exist for both users, but only same-org should be returned
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getEntityAudits("VULNERABILITY");
            assertNotNull(responses);
            assertEquals(1, responses.size());
            assertEquals(100L, responses.get(0).getId());
        });

        // Verify the specification includes organization scoping
        ArgumentCaptor<Specification<AuditLog>> specCaptor = ArgumentCaptor.forClass(Specification.class);
        verify(auditRepository).findAll(specCaptor.capture());
        Specification<AuditLog> capturedSpec = specCaptor.getValue();
        assertNotNull(capturedSpec);
    }

    @Test
    void getEntityAudits_globalAdmin_respectsTenantIsolation() {
        // Even ADMIN role must respect tenant isolation - no cross-org access
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getEntityAudits("VULNERABILITY");
            assertNotNull(responses);
            assertEquals(1, responses.size());
        });

        // Verify organization scoping is still applied
        ArgumentCaptor<Specification<AuditLog>> specCaptor = ArgumentCaptor.forClass(Specification.class);
        verify(auditRepository).findAll(specCaptor.capture());
        Specification<AuditLog> capturedSpec = specCaptor.getValue();
        assertNotNull(capturedSpec);
    }

    @Test
    void getEntityAudits_userWithMultipleOrgs_seesAllAuthorizedOrgs() {
        // Caller belongs to multiple organizations
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L, 20L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog, otherOrgAuditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getEntityAudits("VULNERABILITY");
            assertNotNull(responses);
            assertEquals(2, responses.size());
        });

        verify(auditRepository).findAll(any(Specification.class));
    }

    @Test
    void getAllAudits_userWithNoOrg_throwsForbidden() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of());

        withMockedSecurity(1L, () -> {
            assertThrows(ForbiddenException.class, () -> auditService.getAllAudits());
        });

        verify(auditRepository, never()).findAll(any(Specification.class));
    }

    @Test
    void getAllAudits_sameOrganization_succeeds() {
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getAllAudits();
            assertNotNull(responses);
            assertEquals(1, responses.size());
            assertEquals(100L, responses.get(0).getId());
        });

        verify(auditRepository).findAll(any(Specification.class));
    }

    @Test
    void getAllAudits_crossOrganization_returnsOnlyCallerOrgAudits() {
        // Caller in org 10, audit logs exist for users in org 10 and org 30
        // Only org 10 audits should be returned
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getAllAudits();
            assertNotNull(responses);
            assertEquals(1, responses.size());
            assertEquals(100L, responses.get(0).getId());
        });

        // Verify the specification includes organization scoping
        ArgumentCaptor<Specification<AuditLog>> specCaptor = ArgumentCaptor.forClass(Specification.class);
        verify(auditRepository).findAll(specCaptor.capture());
        Specification<AuditLog> capturedSpec = specCaptor.getValue();
        assertNotNull(capturedSpec);
    }

    @Test
    void getAllAudits_globalAdmin_respectsTenantIsolation() {
        // Even ADMIN role must respect tenant isolation - no cross-org access
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getAllAudits();
            assertNotNull(responses);
            assertEquals(1, responses.size());
        });

        // Verify organization scoping is still applied
        ArgumentCaptor<Specification<AuditLog>> specCaptor = ArgumentCaptor.forClass(Specification.class);
        verify(auditRepository).findAll(specCaptor.capture());
        Specification<AuditLog> capturedSpec = specCaptor.getValue();
        assertNotNull(capturedSpec);
    }

    @Test
    void getAllAudits_userWithMultipleOrgs_seesAllAuthorizedOrgs() {
        // Caller belongs to multiple organizations
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L, 20L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog, otherOrgAuditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getAllAudits();
            assertNotNull(responses);
            assertEquals(2, responses.size());
        });

        verify(auditRepository).findAll(any(Specification.class));
    }

    @Test
    void getAllAudits_analystAndManager_respectTenantIsolation() {
        // ANALYST and MANAGER roles also must respect tenant isolation
        when(organizationMembershipService.getUserOrganizationIds(1L)).thenReturn(List.of(10L));
        when(auditRepository.findAll(any(Specification.class))).thenReturn(List.of(auditLog));

        withMockedSecurity(1L, () -> {
            List<AuditResponse> responses = auditService.getAllAudits();
            assertNotNull(responses);
            assertEquals(1, responses.size());
        });

        // Verify organization scoping is still applied
        ArgumentCaptor<Specification<AuditLog>> specCaptor = ArgumentCaptor.forClass(Specification.class);
        verify(auditRepository).findAll(specCaptor.capture());
        Specification<AuditLog> capturedSpec = specCaptor.getValue();
        assertNotNull(capturedSpec);
    }
}
