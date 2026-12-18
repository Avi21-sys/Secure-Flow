package com.secureflow.secureflow_backend.organization.service;

import com.secureflow.secureflow_backend.common.exception.ConflictException;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.service.NotificationService;
import com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.dto.OrganizationMembershipResponse;
import com.secureflow.secureflow_backend.organization.dto.UpdateOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class OrganizationMembershipServiceImplTest {

    @Mock
    private OrganizationMembershipRepository membershipRepository;

    @Mock
    private OrganizationRepository organizationRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private NotificationService notificationService;

    @InjectMocks
    private OrganizationMembershipServiceImpl organizationMembershipService;

    private Organization organization;
    private User user;
    private User adminUser;
    private User ownerUser;

    @BeforeEach
    void setUp() {
        organization = Organization.builder()
                .id(20L)
                .name("Test Organization")
                .email("org@test.com")
                .build();

        user = User.builder()
                .id(1L)
                .name("Regular User")
                .email("user@test.com")
                .build();

        adminUser = User.builder()
                .id(2L)
                .name("Admin User")
                .email("admin@test.com")
                .build();

        ownerUser = User.builder()
                .id(3L)
                .name("Owner User")
                .email("owner@test.com")
                .build();

        // Default lenient stubs
        lenient().when(organizationRepository.findById(anyLong())).thenReturn(Optional.of(organization));
        lenient().when(userRepository.findById(anyLong())).thenReturn(Optional.of(user));
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(anyLong(), anyLong(), anyList()))
                .thenReturn(Optional.empty());
        lenient().when(membershipRepository.existsByUserIdAndOrganizationId(anyLong(), anyLong())).thenReturn(false);
        lenient().when(membershipRepository.countByOrganizationIdAndRole(anyLong(), any())).thenReturn(1L);
        lenient().when(membershipRepository.findByOrganizationIdAndRoleForUpdate(anyLong(), any()))
                .thenReturn(List.of());
    }

    private void withMockedSecurity(Long userId, Runnable testCode) {
        try (MockedStatic<SecurityUtils> securityUtilsMock = mockStatic(SecurityUtils.class)) {
            securityUtilsMock.when(SecurityUtils::getCurrentUserId).thenReturn(userId);
            testCode.run();
        }
    }

    @Test
    void addMember_adminCannotGrantOwnerRole_throwsForbidden() {
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(anyLong(), anyLong(), anyList()))
                .thenReturn(Optional.empty()); // current user is not OWNER

        AddOrganizationMemberRequest request = AddOrganizationMemberRequest.builder()
                .userId(1L)
                .role(OrganizationRole.OWNER)
                .build();

        withMockedSecurity(2L, () -> { // adminUser.id = 2L
            assertThrows(ForbiddenException.class, () ->
                    organizationMembershipService.addMember(20L, request, 2L)
            );
        });

        verify(membershipRepository, never()).save(any());
    }

    @Test
    void addMember_ownerCanGrantOwnerRole_succeeds() {
        OrganizationMembership savedMembership = OrganizationMembership.builder()
                .user(user)
                .organization(organization)
                .role(OrganizationRole.OWNER)
                .joinedAt(LocalDateTime.now())
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(anyLong(), anyLong(), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership())); // current user IS OWNER
        lenient().when(membershipRepository.save(any())).thenReturn(savedMembership);

        AddOrganizationMemberRequest request = AddOrganizationMemberRequest.builder()
                .userId(1L)
                .role(OrganizationRole.OWNER)
                .build();

        withMockedSecurity(3L, () -> { // ownerUser.id = 3L
            OrganizationMembershipResponse response = organizationMembershipService.addMember(20L, request, 3L);
            assertEquals(OrganizationRole.OWNER, response.getRole());
        });

        verify(membershipRepository).save(any());
    }

    @Test
    void addMember_adminCanGrantAdminRole_succeeds() {
        OrganizationMembership savedMembership = OrganizationMembership.builder()
                .user(user)
                .organization(organization)
                .role(OrganizationRole.ADMIN)
                .joinedAt(LocalDateTime.now())
                .build();

        // Admin user (2L) is an admin
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(2L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership()));
        lenient().when(membershipRepository.save(any())).thenReturn(savedMembership);

        AddOrganizationMemberRequest request = AddOrganizationMemberRequest.builder()
                .userId(1L)
                .role(OrganizationRole.ADMIN)
                .build();

        withMockedSecurity(2L, () -> { // adminUser.id = 2L
            OrganizationMembershipResponse response = organizationMembershipService.addMember(20L, request, 2L);
            assertEquals(OrganizationRole.ADMIN, response.getRole());
        });

        verify(membershipRepository).save(any());
    }

    @Test
    void removeMember_lastOwnerCannotBeRemoved_throwsForbidden() {
        OrganizationMembership ownerMembership = OrganizationMembership.builder()
                .user(ownerUser)
                .organization(organization)
                .role(OrganizationRole.OWNER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationId(3L, 20L)).thenReturn(Optional.of(ownerMembership));
        lenient().when(membershipRepository.findByOrganizationIdAndRoleForUpdate(20L, OrganizationRole.OWNER))
                .thenReturn(List.of(ownerMembership)); // Only one owner exists

        withMockedSecurity(2L, () -> { // adminUser tries to remove owner
            assertThrows(ForbiddenException.class, () ->
                    organizationMembershipService.removeMember(20L, 3L, 2L)
            );
        });

        verify(membershipRepository, never()).deleteByUserIdAndOrganizationId(anyLong(), anyLong());
    }

    @Test
    void removeMember_nonLastOwnerCanBeRemoved_succeeds() {
        OrganizationMembership ownerMembership = OrganizationMembership.builder()
                .user(ownerUser)
                .organization(organization)
                .role(OrganizationRole.OWNER)
                .build();

        OrganizationMembership ownerMembership2 = OrganizationMembership.builder()
                .user(user)
                .organization(organization)
                .role(OrganizationRole.OWNER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationId(3L, 20L)).thenReturn(Optional.of(ownerMembership));
        lenient().when(membershipRepository.findByOrganizationIdAndRoleForUpdate(20L, OrganizationRole.OWNER))
                .thenReturn(List.of(ownerMembership, ownerMembership2)); // Two owners exist

        withMockedSecurity(3L, () -> { // ownerUser removes themselves (self-removal allowed for non-last owner)
            organizationMembershipService.removeMember(20L, 3L, 3L);
        });

        verify(membershipRepository).deleteByUserIdAndOrganizationId(3L, 20L);
    }

    @Test
    void removeMember_adminCanRemoveNonOwner_succeeds() {
        OrganizationMembership member = OrganizationMembership.builder()
                .user(user)
                .organization(organization)
                .role(OrganizationRole.MEMBER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationId(1L, 20L)).thenReturn(Optional.of(member));
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(2L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership())); // admin is admin/owner

        withMockedSecurity(2L, () -> {
            organizationMembershipService.removeMember(20L, 1L, 2L);
        });

        verify(membershipRepository).deleteByUserIdAndOrganizationId(1L, 20L);
    }

    @Test
    void updateMember_demoteLastOwner_throwsForbidden() {
        OrganizationMembership ownerMembership = OrganizationMembership.builder()
                .user(ownerUser)
                .organization(organization)
                .role(OrganizationRole.OWNER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationId(3L, 20L)).thenReturn(Optional.of(ownerMembership));
        lenient().when(membershipRepository.findByOrganizationIdAndRoleForUpdate(20L, OrganizationRole.OWNER))
                .thenReturn(List.of(ownerMembership)); // Only one owner exists
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(2L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership())); // admin is admin/owner

        UpdateOrganizationMemberRequest request = UpdateOrganizationMemberRequest.builder()
                .role(OrganizationRole.ADMIN)
                .build();

        withMockedSecurity(2L, () -> {
            assertThrows(ForbiddenException.class, () ->
                    organizationMembershipService.updateMember(20L, 3L, request, 2L)
            );
        });

        verify(membershipRepository, never()).save(any());
    }

    @Test
    void updateMember_adminCannotGrantOwnerRole_throwsForbidden() {
        OrganizationMembership member = OrganizationMembership.builder()
                .user(user)
                .organization(organization)
                .role(OrganizationRole.MEMBER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationId(1L, 20L)).thenReturn(Optional.of(member));
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(2L), eq(20L), anyList()))
                .thenReturn(Optional.empty()); // current user is NOT owner

        UpdateOrganizationMemberRequest request = UpdateOrganizationMemberRequest.builder()
                .role(OrganizationRole.OWNER)
                .build();

        withMockedSecurity(2L, () -> { // adminUser.id = 2L
            assertThrows(ForbiddenException.class, () ->
                    organizationMembershipService.updateMember(20L, 1L, request, 2L)
            );
        });

        verify(membershipRepository, never()).save(any());
    }

    @Test
    void addMember_duplicateMembership_throwsConflict() {
        lenient().when(membershipRepository.existsByUserIdAndOrganizationId(anyLong(), anyLong())).thenReturn(true);
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(3L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership())); // current user is OWNER

        AddOrganizationMemberRequest request = AddOrganizationMemberRequest.builder()
                .userId(1L)
                .role(OrganizationRole.MEMBER)
                .build();

        withMockedSecurity(3L, () -> {
            assertThrows(ConflictException.class, () ->
                    organizationMembershipService.addMember(20L, request, 3L)
            );
        });
    }

    @Test
    void isUserAdminOfOrganization_returnsCorrectly() {
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(1L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership()));

        withMockedSecurity(1L, () -> {
            assertTrue(organizationMembershipService.isUserAdminOfOrganization(1L, 20L));
        });

        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(1L), eq(20L), anyList()))
                .thenReturn(Optional.empty());

        withMockedSecurity(1L, () -> {
            assertFalse(organizationMembershipService.isUserAdminOfOrganization(1L, 20L));
        });
    }

    @Test
    void isUserOwnerOfOrganization_returnsCorrectly() {
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(1L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership()));

        withMockedSecurity(1L, () -> {
            assertTrue(organizationMembershipService.isUserOwnerOfOrganization(1L, 20L));
        });

        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(1L), eq(20L), anyList()))
                .thenReturn(Optional.empty());

        withMockedSecurity(1L, () -> {
            assertFalse(organizationMembershipService.isUserOwnerOfOrganization(1L, 20L));
        });
    }

    // ==================== NOTIFICATION TESTS ====================

    @Test
    void addMember_createsNotificationForAddedMember() {
        OrganizationMembership savedMembership = OrganizationMembership.builder()
                .user(user)
                .organization(organization)
                .role(OrganizationRole.MEMBER)
                .joinedAt(LocalDateTime.now())
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(3L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership())); // current user is OWNER
        lenient().when(membershipRepository.save(any())).thenReturn(savedMembership);

        AddOrganizationMemberRequest request = AddOrganizationMemberRequest.builder()
                .userId(1L)
                .role(OrganizationRole.MEMBER)
                .build();

        withMockedSecurity(3L, () -> { // ownerUser.id = 3L adds user (1L)
            organizationMembershipService.addMember(20L, request, 3L);
        });

        verify(notificationService).createNotification(
                eq(1L),
                eq("You have been added to organization: Test Organization"),
                eq(NotificationType.ORGANIZATION_MEMBER_ADDED),
                eq(20L),
                eq("ORGANIZATION")
        );
    }

    @Test
    void addMember_selfAddition_doesNotCreateNotification() {
        OrganizationMembership savedMembership = OrganizationMembership.builder()
                .user(ownerUser)
                .organization(organization)
                .role(OrganizationRole.ADMIN)
                .joinedAt(LocalDateTime.now())
                .build();

        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(3L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership())); // current user is OWNER
        lenient().when(userRepository.findById(3L)).thenReturn(Optional.of(ownerUser));
        lenient().when(membershipRepository.save(any())).thenReturn(savedMembership);

        AddOrganizationMemberRequest request = AddOrganizationMemberRequest.builder()
                .userId(3L) // Adding self
                .role(OrganizationRole.ADMIN)
                .build();

        withMockedSecurity(3L, () -> { // ownerUser adds themselves
            organizationMembershipService.addMember(20L, request, 3L);
        });

        verify(notificationService, never()).createNotification(
                anyLong(), anyString(), any(), anyLong(), anyString()
        );
    }

    @Test
    void addMember_duplicateMembership_throwsConflictAndNoNotification() {
        lenient().when(membershipRepository.existsByUserIdAndOrganizationId(anyLong(), anyLong())).thenReturn(true);
        lenient().when(membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(eq(3L), eq(20L), anyList()))
                .thenReturn(Optional.of(new OrganizationMembership())); // current user is OWNER

        AddOrganizationMemberRequest request = AddOrganizationMemberRequest.builder()
                .userId(1L)
                .role(OrganizationRole.MEMBER)
                .build();

        withMockedSecurity(3L, () -> {
            assertThrows(ConflictException.class, () ->
                    organizationMembershipService.addMember(20L, request, 3L)
            );
        });

        verify(notificationService, never()).createNotification(
                anyLong(), anyString(), any(), anyLong(), anyString()
        );
    }

    @Test
    void addMemberInternal_createsNoNotification() {
        OrganizationMembership membership = OrganizationMembership.builder()
                .user(user)
                .role(OrganizationRole.MEMBER)
                .build();

        lenient().when(membershipRepository.existsByUserIdAndOrganizationId(anyLong(), anyLong())).thenReturn(false);

        withMockedSecurity(3L, () -> {
            organizationMembershipService.addMemberInternal(20L, membership);
        });

        verify(notificationService, never()).createNotification(
                anyLong(), anyString(), any(), anyLong(), anyString()
        );
    }
}