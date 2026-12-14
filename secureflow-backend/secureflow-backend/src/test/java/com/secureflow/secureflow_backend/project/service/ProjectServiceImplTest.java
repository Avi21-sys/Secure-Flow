package com.secureflow.secureflow_backend.project.service;

import com.secureflow.secureflow_backend.audit.service.AuditService;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.dto.CreateProjectRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectResponse;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ProjectServiceImplTest {

    @Mock
    private ProjectRepository projectRepository;

    @Mock
    private OrganizationRepository organizationRepository;

    @Mock
    private AuditService auditService;

    @Mock
    private OrganizationMembershipService organizationMembershipService;

    @Mock
    private UserRepository userRepository;

    @Mock
    private ProjectMembershipService projectMembershipService;

    @InjectMocks
    private ProjectServiceImpl projectService;

    private Organization organization;
    private User currentUser;
    private Project savedProject;

    @BeforeEach
    void setUp() {
        organization = Organization.builder()
                .id(20L)
                .name("Test Organization")
                .email("org@test.com")
                .build();

        currentUser = User.builder()
                .id(1L)
                .name("Creator User")
                .email("creator@test.com")
                .build();

        savedProject = Project.builder()
                .id(10L)
                .name("New Project")
                .description("Test project")
                .applicationUrl("https://example.test")
                .organization(organization)
                .build();

        lenient().when(organizationRepository.findById(anyLong())).thenReturn(Optional.of(organization));
        lenient().when(organizationMembershipService.isUserMemberOfOrganization(anyLong(), anyLong())).thenReturn(true);
        lenient().when(projectRepository.save(any())).thenReturn(savedProject);
        lenient().when(userRepository.findById(anyLong())).thenReturn(Optional.of(currentUser));
    }

    private void withMockedSecurity(Long userId, Runnable testCode) {
        try (MockedStatic<SecurityUtils> securityUtilsMock = mockStatic(SecurityUtils.class)) {
            securityUtilsMock.when(SecurityUtils::getCurrentUserId).thenReturn(userId);
            testCode.run();
        }
    }

    @Test
    void createProject_creatorBecomesOwner_membershipCreated() {
        ArgumentCaptor<ProjectMembership> membershipCaptor = ArgumentCaptor.forClass(ProjectMembership.class);
        ArgumentCaptor<Long> projectIdCaptor = ArgumentCaptor.forClass(Long.class);

        doNothing().when(projectMembershipService).addMemberInternal(projectIdCaptor.capture(), membershipCaptor.capture());

        CreateProjectRequest request = CreateProjectRequest.builder()
                .name("New Project")
                .description("Test project")
                .applicationUrl("https://example.test")
                .organizationId(20L)
                .build();

        withMockedSecurity(1L, () -> {
            ProjectResponse response = projectService.createProject(request);

            assertEquals("New Project", response.getName());
            assertEquals(20L, response.getOrganizationId());

            // Verify project membership service was called with correct project ID
            verify(projectMembershipService).addMemberInternal(projectIdCaptor.capture(), any(ProjectMembership.class));

            // Verify the captured membership has OWNER role
            ProjectMembership capturedMembership = membershipCaptor.getValue();
            assertNotNull(capturedMembership);
            assertEquals(ProjectRole.OWNER, capturedMembership.getRole());
            assertEquals(currentUser.getId(), capturedMembership.getUser().getId());

            // Verify project ID was passed correctly (should be the saved project ID)
            Long capturedProjectId = projectIdCaptor.getValue();
            assertEquals(10L, capturedProjectId);
        });

        verify(auditService).logActivity(anyLong(), any(), eq("PROJECT"), anyLong(), anyString());
    }

    @Test
    void createProject_userNotMemberOfOrganization_throwsForbidden() {
        when(organizationMembershipService.isUserMemberOfOrganization(anyLong(), anyLong())).thenReturn(false);

        CreateProjectRequest request = CreateProjectRequest.builder()
                .name("New Project")
                .organizationId(20L)
                .build();

        withMockedSecurity(1L, () -> {
            assertThrows(ForbiddenException.class, () ->
                    projectService.createProject(request)
            );
        });

        verify(projectRepository, never()).save(any());
    }

    @Test
    void createProject_organizationNotFound_throwsResourceNotFound() {
        when(organizationRepository.findById(anyLong())).thenReturn(Optional.empty());

        CreateProjectRequest request = CreateProjectRequest.builder()
                .name("New Project")
                .organizationId(999L)
                .build();

        withMockedSecurity(1L, () -> {
            assertThrows(ResourceNotFoundException.class, () ->
                    projectService.createProject(request)
            );
        });
    }

    @Test
    void createProject_userNotFound_throwsResourceNotFound() {
        when(userRepository.findById(anyLong())).thenReturn(Optional.empty());

        CreateProjectRequest request = CreateProjectRequest.builder()
                .name("New Project")
                .organizationId(20L)
                .build();

        withMockedSecurity(1L, () -> {
            assertThrows(ResourceNotFoundException.class, () ->
                    projectService.createProject(request)
            );
        });
    }

    @Test
    void getProjectById_nonMemberCannotAccess_throwsForbidden() {
        when(projectMembershipService.isUserMemberOfProject(999L, 10L)).thenReturn(false);

        withMockedSecurity(999L, () -> { // Different user ID
            assertThrows(ForbiddenException.class, () ->
                    projectService.getProjectById(10L)
            );
        });
    }
}