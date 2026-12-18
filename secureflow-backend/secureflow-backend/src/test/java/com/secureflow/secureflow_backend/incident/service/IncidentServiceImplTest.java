package com.secureflow.secureflow_backend.incident.service;

import com.secureflow.secureflow_backend.audit.service.AuditService;
import com.secureflow.secureflow_backend.common.dto.PagedResponse;
import com.secureflow.secureflow_backend.common.exception.InvalidRequestException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.incident.dto.CreateIncidentRequest;
import com.secureflow.secureflow_backend.incident.dto.IncidentResponse;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.service.NotificationService;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.*;
import org.springframework.data.jpa.domain.Specification;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class IncidentServiceImplTest {

    @Mock
    private IncidentRepository incidentRepository;

    @Mock
    private VulnerabilityRespository vulnerabilityRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private AuditService auditService;

    @Mock
    private ProjectMembershipService projectMembershipService;

    @Mock
    private NotificationService notificationService;

    @InjectMocks
    private IncidentServiceImpl incidentService;

    private Vulnerability vulnerability;
    private Incident incident;
    private User currentUser;
    private User incidentAssignee;
    private User vulnerabilityAssignee;
    private User projectOwner;

    @BeforeEach
    void setUp() {
        currentUser = User.builder()
                .id(1L)
                .name("Current User")
                .email("current@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();

        incidentAssignee = User.builder()
                .id(2L)
                .name("Incident Assignee")
                .email("incident@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();

        vulnerabilityAssignee = User.builder()
                .id(3L)
                .name("Vulnerability Assignee")
                .email("vuln@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();

        projectOwner = User.builder()
                .id(4L)
                .name("Project Owner")
                .email("owner@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();

        Project project = Project.builder()
                .id(10L)
                .name("Test Project")
                .build();

        vulnerability = Vulnerability.builder()
                .id(10L)
                .title("SQL Injection")
                .project(project)
                .build();

        incident = Incident.builder()
                .id(1L)
                .title("Production security incident")
                .description("Potential exploitation detected")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vulnerability)
                .createdAt(LocalDateTime.of(2026, 1, 15, 10, 30))
                .build();

        // Mock project membership service (lenient to avoid UnnecessaryStubbing errors)
        lenient().when(projectMembershipService.isUserMemberOfProject(anyLong(), anyLong())).thenReturn(true);
        lenient().when(projectMembershipService.getProjectOwnerAndAdminUserIds(anyLong())).thenReturn(Set.of());
        lenient().when(userRepository.findById(1L)).thenReturn(java.util.Optional.of(currentUser));
        lenient().when(userRepository.findById(2L)).thenReturn(java.util.Optional.of(incidentAssignee));
        lenient().when(userRepository.findById(3L)).thenReturn(java.util.Optional.of(vulnerabilityAssignee));
        lenient().when(userRepository.findById(4L)).thenReturn(java.util.Optional.of(projectOwner));
    }

    private void withMockedSecurity(Runnable testCode) {
        try (MockedStatic<SecurityUtils> securityUtilsMock = mockStatic(SecurityUtils.class)) {
            securityUtilsMock.when(SecurityUtils::getCurrentUserId).thenReturn(1L);
            testCode.run();
        }
    }

    @Test
    void getIncidents_shouldReturnContentAndPaginationMetadata() {
        Page<Incident> pageResult = new PageImpl<>(
                List.of(incident),
                PageRequest.of(0, 10, Sort.by(Sort.Direction.DESC, "createdAt")),
                21
        );

        when(incidentRepository.findAll(
                any(Specification.class),
                any(Pageable.class)
        )).thenReturn(pageResult);

        withMockedSecurity(() -> {
            PagedResponse<IncidentResponse> result =
                    incidentService.getIncidents(
                            0, 10, "createdAt", "desc",
                            null, null, null, null
                    );

            assertEquals(0, result.getPage());
            assertEquals(10, result.getSize());
            assertEquals(21, result.getTotalElements());
            assertEquals(3, result.getTotalPages());
            assertTrue(result.isFirst());
            assertFalse(result.isLast());
            assertEquals(1, result.getContent().size());

            IncidentResponse response = result.getContent().get(0);
            assertEquals(1L, response.getId());
            assertEquals("Production security incident", response.getTitle());
            assertEquals(IncidentSeverity.P2_HIGH, response.getSeverity());
            assertEquals(IncidentStatus.OPEN, response.getStatus());
            assertEquals(10L, response.getVulnerabilityId());
            assertEquals("SQL Injection", response.getVulnerabilityTitle());
            assertNull(response.getAssignedUserId());
            assertNull(response.getAssignedUserName());
        });
    }

    @Test
    void getIncidents_shouldPassRequestedPageSizeAndSort() {
        Page<Incident> pageResult = new PageImpl<>(
                List.of(),
                PageRequest.of(2, 5, Sort.by(Sort.Direction.ASC, "title")),
                0
        );

        when(incidentRepository.findAll(
                any(Specification.class),
                any(Pageable.class)
        )).thenReturn(pageResult);

        withMockedSecurity(() -> {
            incidentService.getIncidents(
                    2, 5, "title", "asc",
                    null, null, null, null
            );

            ArgumentCaptor<Pageable> captor =
                    ArgumentCaptor.forClass(Pageable.class);

            verify(incidentRepository).findAll(
                    any(Specification.class),
                    captor.capture()
            );

            Pageable pageable = captor.getValue();

            assertEquals(2, pageable.getPageNumber());
            assertEquals(5, pageable.getPageSize());
            assertEquals(
                    Sort.Direction.ASC,
                    pageable.getSort().getOrderFor("title").getDirection()
            );
        });
    }

    @Test
    void getIncidents_shouldFallbackForUnsupportedSortField() {
        when(incidentRepository.findAll(
                any(Specification.class),
                any(Pageable.class)
        )).thenReturn(new PageImpl<>(List.of()));

        withMockedSecurity(() -> {
            incidentService.getIncidents(
                    0, 10, "password", "desc",
                    null, null, null, null
            );

            ArgumentCaptor<Pageable> captor =
                    ArgumentCaptor.forClass(Pageable.class);

            verify(incidentRepository).findAll(
                    any(Specification.class),
                    captor.capture()
            );

            Sort sort = captor.getValue().getSort();

            assertNotNull(sort.getOrderFor("createdAt"));
            assertNull(sort.getOrderFor("password"));
        });
    }

    @Test
    void getIncidents_shouldRejectNegativePage() {
        withMockedSecurity(() -> {
            assertThrows(
                    InvalidRequestException.class,
                    () -> incidentService.getIncidents(
                            -1, 10, "createdAt", "desc",
                            null, null, null, null
                    )
            );

            verifyNoInteractions(incidentRepository);
        });
    }

    @Test
    void getIncidents_shouldRejectPageSizeAbove100() {
        withMockedSecurity(() -> {
            assertThrows(
                    InvalidRequestException.class,
                    () -> incidentService.getIncidents(
                            0, 101, "createdAt", "desc",
                            null, null, null, null
                    )
            );

            verifyNoInteractions(incidentRepository);
        });
    }

    @Test
    void getIncidents_shouldRejectInvalidSortDirection() {
        withMockedSecurity(() -> {
            assertThrows(
                    InvalidRequestException.class,
                    () -> incidentService.getIncidents(
                            0, 10, "createdAt", "sideways",
                            null, null, null, null
                    )
            );

            verifyNoInteractions(incidentRepository);
        });
    }

    @Test
    void getIncidents_shouldAcceptAllOptionalFilters() {
        when(incidentRepository.findAll(
                any(Specification.class),
                any(Pageable.class)
        )).thenReturn(new PageImpl<>(List.of()));

        withMockedSecurity(() -> {
            assertDoesNotThrow(() ->
                    incidentService.getIncidents(
                            0, 10, "createdAt", "desc",
                            IncidentStatus.OPEN,
                            IncidentSeverity.P2_HIGH,
                            10L,
                            20L
                    )
            );

            verify(incidentRepository).findAll(
                    any(Specification.class),
                    any(Pageable.class)
            );
        });
    }

    // ==================== INCIDENT CREATION NOTIFICATION TESTS ====================

    private CreateIncidentRequest createIncidentRequest(Long assignedToId) {
        return CreateIncidentRequest.builder()
                .title("Test Incident")
                .description("Test Description")
                .severity(IncidentSeverity.P2_HIGH)
                .vulnerabilityId(10L)
                .assignedToId(assignedToId)
                .build();
    }

    @Test
    void createIncident_withAssignee_notifiesIncidentAssignee() {
        CreateIncidentRequest request = createIncidentRequest(2L);

        when(vulnerabilityRepository.findById(10L)).thenReturn(java.util.Optional.of(vulnerability));
        when(userRepository.findById(2L)).thenReturn(java.util.Optional.of(incidentAssignee));
        when(incidentRepository.save(any(Incident.class))).thenAnswer(inv -> {
            Incident i = inv.getArgument(0);
            i.setId(1L);
            return i;
        });

        withMockedSecurity(() -> {
            incidentService.createIncident(request);

            verify(notificationService).createNotification(
                    eq(2L),
                    eq("Incident 'Test Incident' created for vulnerability: SQL Injection"),
                    eq(NotificationType.INCIDENT_CREATED),
                    eq(1L),
                    eq("INCIDENT")
            );
        });
    }

    @Test
    void createIncident_withoutAssignee_notifiesVulnerabilityAssigneeAndOwners() {
        vulnerability.setAssignedTo(vulnerabilityAssignee);
        when(projectMembershipService.getProjectOwnerAndAdminUserIds(10L)).thenReturn(Set.of(4L));

        CreateIncidentRequest request = createIncidentRequest(null);

        when(vulnerabilityRepository.findById(10L)).thenReturn(java.util.Optional.of(vulnerability));
        when(incidentRepository.save(any(Incident.class))).thenAnswer(inv -> {
            Incident i = inv.getArgument(0);
            i.setId(1L);
            return i;
        });

        withMockedSecurity(() -> {
            incidentService.createIncident(request);

            // Should notify vulnerability assignee and project owner
            verify(notificationService).createNotification(
                    eq(3L), anyString(), eq(NotificationType.INCIDENT_CREATED), eq(1L), eq("INCIDENT")
            );
            verify(notificationService).createNotification(
                    eq(4L), anyString(), eq(NotificationType.INCIDENT_CREATED), eq(1L), eq("INCIDENT")
            );
        });
    }

    @Test
    void createIncident_notifiesProjectOwnersAndAdmins() {
        when(projectMembershipService.getProjectOwnerAndAdminUserIds(10L)).thenReturn(Set.of(4L));

        CreateIncidentRequest request = createIncidentRequest(null);

        when(vulnerabilityRepository.findById(10L)).thenReturn(java.util.Optional.of(vulnerability));
        when(incidentRepository.save(any(Incident.class))).thenAnswer(inv -> {
            Incident i = inv.getArgument(0);
            i.setId(1L);
            return i;
        });

        withMockedSecurity(() -> {
            incidentService.createIncident(request);

            verify(notificationService).createNotification(
                    eq(4L), anyString(), eq(NotificationType.INCIDENT_CREATED), eq(1L), eq("INCIDENT")
            );
        });
    }

    @Test
    void createIncident_excludesActor() {
        // Actor is also the incident assignee
        CreateIncidentRequest request = createIncidentRequest(1L);

        when(vulnerabilityRepository.findById(10L)).thenReturn(java.util.Optional.of(vulnerability));
        when(userRepository.findById(1L)).thenReturn(java.util.Optional.of(currentUser));
        when(incidentRepository.save(any(Incident.class))).thenAnswer(inv -> {
            Incident i = inv.getArgument(0);
            i.setId(1L);
            return i;
        });

        withMockedSecurity(() -> {
            incidentService.createIncident(request);

            verify(notificationService, never()).createNotification(
                    eq(1L), anyString(), eq(NotificationType.INCIDENT_CREATED), anyLong(), anyString()
            );
        });
    }

    @Test
    void createIncident_deduplicatesRecipients() {
        // Incident assignee is also a project admin
        when(projectMembershipService.getProjectOwnerAndAdminUserIds(10L)).thenReturn(Set.of(2L));

        CreateIncidentRequest request = createIncidentRequest(2L);

        when(vulnerabilityRepository.findById(10L)).thenReturn(java.util.Optional.of(vulnerability));
        when(userRepository.findById(2L)).thenReturn(java.util.Optional.of(incidentAssignee));
        when(incidentRepository.save(any(Incident.class))).thenAnswer(inv -> {
            Incident i = inv.getArgument(0);
            i.setId(1L);
            return i;
        });

        withMockedSecurity(() -> {
            incidentService.createIncident(request);

            // Should only be called once despite qualifying as both assignee and admin
            verify(notificationService, times(1)).createNotification(
                    eq(2L), anyString(), eq(NotificationType.INCIDENT_CREATED), anyLong(), anyString()
            );
        });
    }

    @Test
    void createIncident_handlesNullAssignees() {
        // No assignees at all - should create no notifications
        when(projectMembershipService.getProjectOwnerAndAdminUserIds(10L)).thenReturn(Set.of());

        CreateIncidentRequest request = createIncidentRequest(null);

        when(vulnerabilityRepository.findById(10L)).thenReturn(java.util.Optional.of(vulnerability));
        when(incidentRepository.save(any(Incident.class))).thenAnswer(inv -> {
            Incident i = inv.getArgument(0);
            i.setId(1L);
            return i;
        });

        withMockedSecurity(() -> {
            incidentService.createIncident(request);

            verify(notificationService, never()).createNotification(
                    anyLong(), anyString(), eq(NotificationType.INCIDENT_CREATED), anyLong(), anyString()
            );
        });
    }

    @Test
    void createIncident_notifiesBothAssigneesWhenDifferent() {
        vulnerability.setAssignedTo(vulnerabilityAssignee);
        when(projectMembershipService.getProjectOwnerAndAdminUserIds(10L)).thenReturn(Set.of());

        CreateIncidentRequest request = createIncidentRequest(2L);

        when(vulnerabilityRepository.findById(10L)).thenReturn(java.util.Optional.of(vulnerability));
        when(userRepository.findById(2L)).thenReturn(java.util.Optional.of(incidentAssignee));
        // vulnerabilityAssignee is already set on vulnerability, not looked up from userRepository
        lenient().when(userRepository.findById(3L)).thenReturn(java.util.Optional.of(vulnerabilityAssignee));
        when(incidentRepository.save(any(Incident.class))).thenAnswer(inv -> {
            Incident i = inv.getArgument(0);
            i.setId(1L);
            return i;
        });

        withMockedSecurity(() -> {
            incidentService.createIncident(request);

            verify(notificationService).createNotification(
                    eq(2L), anyString(), eq(NotificationType.INCIDENT_CREATED), eq(1L), eq("INCIDENT")
            );
            verify(notificationService).createNotification(
                    eq(3L), anyString(), eq(NotificationType.INCIDENT_CREATED), eq(1L), eq("INCIDENT")
            );
        });
    }
}