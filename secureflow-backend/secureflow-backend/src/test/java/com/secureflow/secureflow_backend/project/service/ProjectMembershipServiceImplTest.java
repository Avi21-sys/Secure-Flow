package com.secureflow.secureflow_backend.project.service;

import com.secureflow.secureflow_backend.common.exception.ConflictException;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.service.NotificationService;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.dto.AddProjectMemberRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectMembershipResponse;
import com.secureflow.secureflow_backend.project.dto.UpdateProjectMemberRequest;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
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
class ProjectMembershipServiceImplTest {

    @Mock
    private ProjectMembershipRepository membershipRepository;

    @Mock
    private ProjectRepository projectRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private OrganizationMembershipService organizationMembershipService;

    @Mock
    private NotificationService notificationService;

    @InjectMocks
    private ProjectMembershipServiceImpl projectMembershipService;

    private Project project;
    private User user;
    private User adminUser;
    private User ownerUser;
    private Organization organization;

    @BeforeEach
    void setUp() {
        organization = Organization.builder()
                .id(20L)
                .name("Test Organization")
                .email("org@test.com")
                .build();

        project = Project.builder()
                .id(10L)
                .name("Test Project")
                .applicationUrl("https://example.test")
                .organization(organization)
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
        lenient().when(projectRepository.findById(anyLong())).thenReturn(Optional.of(project));
        lenient().when(userRepository.findById(anyLong())).thenReturn(Optional.of(user));
        lenient().when(organizationMembershipService.isUserMemberOfOrganization(anyLong(), anyLong())).thenReturn(true);
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(anyLong(), anyLong(), anyList()))
                .thenReturn(Optional.empty());
        lenient().when(membershipRepository.existsByUserIdAndProjectId(anyLong(), anyLong())).thenReturn(false);
        lenient().when(membershipRepository.save(any())).thenAnswer(inv -> {
            ProjectMembership m = inv.getArgument(0);
            if (m != null && m.getJoinedAt() == null) {
                m.setJoinedAt(LocalDateTime.now());
            }
            return m;
        });
        lenient().when(membershipRepository.countByProjectIdAndRole(anyLong(), any())).thenReturn(1L);
        lenient().when(membershipRepository.findByProjectIdAndRoleForUpdate(anyLong(), any()))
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
        // ADMIN user (not OWNER) tries to add a member with OWNER role
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(anyLong(), anyLong(), anyList()))
                .thenReturn(Optional.empty()); // current user is not OWNER

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(1L)
                .role(ProjectRole.OWNER)
                .build();

        withMockedSecurity(2L, () -> { // adminUser.id = 2L
            assertThrows(ForbiddenException.class, () ->
                    projectMembershipService.addMember(10L, request, 2L)
            );
        });

        verify(membershipRepository, never()).save(any());
    }

    @Test
    void addMember_ownerCanGrantOwnerRole_succeeds() {
        // OWNER user adds a member with OWNER role
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(anyLong(), anyLong(), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // current user IS OWNER

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(1L)
                .role(ProjectRole.OWNER)
                .build();

        withMockedSecurity(3L, () -> { // ownerUser.id = 3L
            ProjectMembershipResponse response = projectMembershipService.addMember(10L, request, 3L);
            assertEquals(ProjectRole.OWNER, response.getRole());
        });

        verify(membershipRepository).save(any());
    }

    @Test
    void addMember_adminCanGrantAdminRole_succeeds() {
        // ADMIN user can grant ADMIN role (not OWNER)
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(2L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // current user is ADMIN
        lenient().when(membershipRepository.save(any())).thenAnswer(inv -> {
            ProjectMembership m = inv.getArgument(0);
            if (m != null && m.getJoinedAt() == null) {
                m.setJoinedAt(LocalDateTime.now());
            }
            return m;
        });

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(1L)
                .role(ProjectRole.ADMIN)
                .build();

        withMockedSecurity(2L, () -> { // adminUser.id = 2L
            ProjectMembershipResponse response = projectMembershipService.addMember(10L, request, 2L);
            assertEquals(ProjectRole.ADMIN, response.getRole());
        });

        verify(membershipRepository).save(any());
    }

    @Test
    void removeMember_lastOwnerCannotBeRemoved_throwsForbidden() {
        ProjectMembership ownerMembership = ProjectMembership.builder()
                .user(ownerUser)
                .project(project)
                .role(ProjectRole.OWNER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndProjectId(3L, 10L)).thenReturn(Optional.of(ownerMembership));
        lenient().when(membershipRepository.findByProjectIdAndRoleForUpdate(10L, ProjectRole.OWNER))
                .thenReturn(List.of(ownerMembership)); // Only one owner exists

        withMockedSecurity(2L, () -> { // adminUser tries to remove owner
            assertThrows(ForbiddenException.class, () ->
                    projectMembershipService.removeMember(10L, 3L, 2L)
            );
        });

        verify(membershipRepository, never()).deleteByUserIdAndProjectId(anyLong(), anyLong());
    }

    @Test
    void removeMember_nonLastOwnerCanBeRemoved_succeeds() {
        ProjectMembership ownerMembership = ProjectMembership.builder()
                .user(ownerUser)
                .project(project)
                .role(ProjectRole.OWNER)
                .build();

        ProjectMembership ownerMembership2 = ProjectMembership.builder()
                .user(user)
                .project(project)
                .role(ProjectRole.OWNER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndProjectId(3L, 10L)).thenReturn(Optional.of(ownerMembership));
        lenient().when(membershipRepository.findByProjectIdAndRoleForUpdate(10L, ProjectRole.OWNER))
                .thenReturn(List.of(ownerMembership, ownerMembership2)); // Two owners exist

        withMockedSecurity(3L, () -> { // ownerUser removes themselves (self-removal allowed for non-last owner)
            projectMembershipService.removeMember(10L, 3L, 3L);
        });

        verify(membershipRepository).deleteByUserIdAndProjectId(3L, 10L);
    }

    @Test
    void removeMember_adminCanRemoveNonOwner_succeeds() {
        ProjectMembership member = ProjectMembership.builder()
                .user(user)
                .project(project)
                .role(ProjectRole.DEVELOPER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndProjectId(1L, 10L)).thenReturn(Optional.of(member));
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(2L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // admin is admin/owner

        withMockedSecurity(2L, () -> {
            projectMembershipService.removeMember(10L, 1L, 2L);
        });

        verify(membershipRepository).deleteByUserIdAndProjectId(1L, 10L);
    }

    @Test
    void updateMember_demoteLastOwner_throwsForbidden() {
        ProjectMembership ownerMembership = ProjectMembership.builder()
                .user(ownerUser)
                .project(project)
                .role(ProjectRole.OWNER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndProjectId(3L, 10L)).thenReturn(Optional.of(ownerMembership));
        lenient().when(membershipRepository.findByProjectIdAndRoleForUpdate(10L, ProjectRole.OWNER))
                .thenReturn(List.of(ownerMembership)); // Only one owner exists
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(2L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // admin is admin/owner

        UpdateProjectMemberRequest request = UpdateProjectMemberRequest.builder()
                .role(ProjectRole.ADMIN)
                .build();

        withMockedSecurity(2L, () -> {
            assertThrows(ForbiddenException.class, () ->
                    projectMembershipService.updateMember(10L, 3L, request, 2L)
            );
        });

        verify(membershipRepository, never()).save(any());
    }

    @Test
    void updateMember_adminCannotGrantOwnerRole_throwsForbidden() {
        ProjectMembership member = ProjectMembership.builder()
                .user(user)
                .project(project)
                .role(ProjectRole.DEVELOPER)
                .build();

        lenient().when(membershipRepository.findByUserIdAndProjectId(1L, 10L)).thenReturn(Optional.of(member));
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(2L), eq(10L), anyList()))
                .thenReturn(Optional.empty()); // current user is NOT owner

        UpdateProjectMemberRequest request = UpdateProjectMemberRequest.builder()
                .role(ProjectRole.OWNER)
                .build();

        withMockedSecurity(2L, () -> { // adminUser.id = 2L
            assertThrows(ForbiddenException.class, () ->
                    projectMembershipService.updateMember(10L, 1L, request, 2L)
            );
        });

        verify(membershipRepository, never()).save(any());
    }

    @Test
    void addMember_userNotInOrganization_throwsForbidden() {
        lenient().when(organizationMembershipService.isUserMemberOfOrganization(anyLong(), anyLong())).thenReturn(false);

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(1L)
                .role(ProjectRole.DEVELOPER)
                .build();

        withMockedSecurity(3L, () -> {
            assertThrows(ForbiddenException.class, () ->
                    projectMembershipService.addMember(10L, request, 3L)
            );
        });
    }

    @Test
    void addMember_duplicateMembership_throwsConflict() {
        lenient().when(membershipRepository.existsByUserIdAndProjectId(anyLong(), anyLong())).thenReturn(true);
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(3L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // current user is OWNER

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(1L)
                .role(ProjectRole.DEVELOPER)
                .build();

        withMockedSecurity(3L, () -> {
            assertThrows(ConflictException.class, () ->
                    projectMembershipService.addMember(10L, request, 3L)
            );
        });
    }

    @Test
    void isUserAdminOfProject_returnsCorrectly() {
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(1L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership()));

        withMockedSecurity(1L, () -> {
            assertTrue(projectMembershipService.isUserAdminOfProject(1L, 10L));
        });

        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(1L), eq(10L), anyList()))
                .thenReturn(Optional.empty());

        withMockedSecurity(1L, () -> {
            assertFalse(projectMembershipService.isUserAdminOfProject(1L, 10L));
        });
    }

    @Test
    void isUserOwnerOfProject_returnsCorrectly() {
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(1L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership()));

        withMockedSecurity(1L, () -> {
            assertTrue(projectMembershipService.isUserOwnerOfProject(1L, 10L));
        });

        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(1L), eq(10L), anyList()))
                .thenReturn(Optional.empty());

        withMockedSecurity(1L, () -> {
            assertFalse(projectMembershipService.isUserOwnerOfProject(1L, 10L));
        });
    }

    // ==================== NOTIFICATION TESTS ====================

    @Test
    void addMember_createsNotificationForAddedMember() {
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(3L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // current user is OWNER

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(1L)
                .role(ProjectRole.DEVELOPER)
                .build();

        withMockedSecurity(3L, () -> { // ownerUser.id = 3L adds user (1L)
            projectMembershipService.addMember(10L, request, 3L);
        });

        verify(notificationService).createNotification(
                eq(1L),
                eq("You have been added to project: Test Project"),
                eq(NotificationType.PROJECT_MEMBER_ADDED),
                eq(10L),
                eq("PROJECT")
        );
    }

    @Test
    void addMember_selfAddition_doesNotCreateNotification() {
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(3L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // current user is OWNER
        lenient().when(userRepository.findById(3L)).thenReturn(Optional.of(ownerUser));

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(3L) // Adding self
                .role(ProjectRole.ADMIN)
                .build();

        withMockedSecurity(3L, () -> { // ownerUser adds themselves
            projectMembershipService.addMember(10L, request, 3L);
        });

        verify(notificationService, never()).createNotification(
                anyLong(), anyString(), any(), anyLong(), anyString()
        );
    }

    @Test
    void addMember_duplicateMembership_throwsConflictAndNoNotification() {
        lenient().when(membershipRepository.existsByUserIdAndProjectId(anyLong(), anyLong())).thenReturn(true);
        lenient().when(membershipRepository.findByUserIdAndProjectIdAndRoleIn(eq(3L), eq(10L), anyList()))
                .thenReturn(Optional.of(new ProjectMembership())); // current user is OWNER

        AddProjectMemberRequest request = AddProjectMemberRequest.builder()
                .userId(1L)
                .role(ProjectRole.DEVELOPER)
                .build();

        withMockedSecurity(3L, () -> {
            assertThrows(ConflictException.class, () ->
                    projectMembershipService.addMember(10L, request, 3L)
            );
        });

        verify(notificationService, never()).createNotification(
                anyLong(), anyString(), any(), anyLong(), anyString()
        );
    }

    @Test
    void addMemberInternal_createsNoNotification() {
        ProjectMembership membership = ProjectMembership.builder()
                .user(user)
                .role(ProjectRole.DEVELOPER)
                .build();

        lenient().when(membershipRepository.existsByUserIdAndProjectId(anyLong(), anyLong())).thenReturn(false);

        withMockedSecurity(3L, () -> {
            projectMembershipService.addMemberInternal(10L, membership);
        });

        verify(notificationService, never()).createNotification(
                anyLong(), anyString(), any(), anyLong(), anyString()
        );
    }
}