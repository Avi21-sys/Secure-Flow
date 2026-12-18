package com.secureflow.secureflow_backend.notification;

import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.incident.dto.CreateIncidentRequest;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.project.dto.AddProjectMemberRequest;
import com.secureflow.secureflow_backend.project.dto.CreateProjectRequest;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.vulnerability.dto.CreateVulnerabilityCommentRequest;
import com.secureflow.secureflow_backend.vulnerability.dto.CreateVulnerabilityRequest;
import com.secureflow.secureflow_backend.vulnerability.dto.UpdateVulnerabilityRequest;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityComment;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatus;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityCommentRepository;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import com.secureflow.secureflow_backend.notification.entity.Notification;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.repository.NotificationRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.WebApplicationContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.List;
import jakarta.annotation.PostConstruct;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.springframework.aop.framework.ProxyFactory;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.support.TransactionTemplate;

import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;

@SpringBootTest(properties = "spring.main.allow-bean-definition-overriding=true")
@ActiveProfiles("test")
@Transactional
@Import(RollbackTestConfig.class)
class NotificationPersistenceIntegrationTest {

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
    private ProjectRepository projectRepository;

    @Autowired
    private ProjectMembershipRepository projectMembershipRepository;

    @Autowired
    private VulnerabilityRespository vulnerabilityRepository;

    @Autowired
    private VulnerabilityCommentRepository commentRepository;

    @Autowired
    private IncidentRepository incidentRepository;

    @Autowired
    private NotificationRepository notificationRepository;

    // Users
    private User ownerUser; // ADMIN global role for creating vulnerabilities/incidents
    private User adminUser; // ANALYST global role for project admin operations
    private User memberUser;
    private User assigneeUser;
    private User adminAssigneeUser;
    private User outsiderUser;

    // Organization
    private Organization org;

    // Projects
    private Project project;

    // Tokens
    private String tokenOwner;
    private String tokenAdmin;
    private String tokenMember;
    private String tokenAssignee;
    private String tokenAdminAssignee;
    private String tokenOutsider;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();

        // Clean up in reverse dependency order
        notificationRepository.deleteAll();
        commentRepository.deleteAll();
        incidentRepository.deleteAll();
        vulnerabilityRepository.deleteAll();
        projectMembershipRepository.deleteAll();
        projectRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        // Create users
        // ownerUser needs ADMIN global role to create vulnerabilities/incidents
        ownerUser = createUser("owner@test.com", "Owner User", Role.ADMIN);
        // adminUser needs ANALYST global role for project operations
        adminUser = createUser("admin@test.com", "Admin User", Role.ANALYST);
        memberUser = createUser("member@test.com", "Member User", Role.DEVELOPER);
        assigneeUser = createUser("assignee@test.com", "Assignee User", Role.DEVELOPER);
        adminAssigneeUser = createUser("adminassignee@test.com", "Admin Assignee User", Role.DEVELOPER);
        outsiderUser = createUser("outsider@test.com", "Outsider User", Role.DEVELOPER);

        // Create organization
        org = Organization.builder()
                .name("Test Organization")
                .email("org@test.com")
                .build();
        org = organizationRepository.save(org);

        // Create organization memberships
        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(ownerUser)
                .organization(org)
                .role(OrganizationRole.OWNER)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(adminUser)
                .organization(org)
                .role(OrganizationRole.ADMIN)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(memberUser)
                .organization(org)
                .role(OrganizationRole.MEMBER)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(assigneeUser)
                .organization(org)
                .role(OrganizationRole.MEMBER)
                .build());

        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(adminAssigneeUser)
                .organization(org)
                .role(OrganizationRole.ADMIN)
                .build());

        // Create project
        project = Project.builder()
                .name("Test Project")
                .description("Test Project Description")
                .applicationUrl("https://test.example.com")
                .organization(org)
                .build();
        project = projectRepository.save(project);

        // Create project memberships
        projectMembershipRepository.save(ProjectMembership.builder()
                .user(ownerUser)
                .project(project)
                .role(ProjectRole.OWNER)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(adminUser)
                .project(project)
                .role(ProjectRole.ADMIN)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(memberUser)
                .project(project)
                .role(ProjectRole.DEVELOPER)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(assigneeUser)
                .project(project)
                .role(ProjectRole.DEVELOPER)
                .build());

        projectMembershipRepository.save(ProjectMembership.builder()
                .user(adminAssigneeUser)
                .project(project)
                .role(ProjectRole.ADMIN)
                .build());

        // Generate tokens
        tokenOwner = jwtUtil.generateToken(ownerUser.getId(), ownerUser.getEmail(), ownerUser.getRole());
        tokenAdmin = jwtUtil.generateToken(adminUser.getId(), adminUser.getEmail(), adminUser.getRole());
        tokenMember = jwtUtil.generateToken(memberUser.getId(), memberUser.getEmail(), memberUser.getRole());
        tokenAssignee = jwtUtil.generateToken(assigneeUser.getId(), assigneeUser.getEmail(), assigneeUser.getRole());
        tokenAdminAssignee = jwtUtil.generateToken(adminAssigneeUser.getId(), adminAssigneeUser.getEmail(), adminAssigneeUser.getRole());
        tokenOutsider = jwtUtil.generateToken(outsiderUser.getId(), outsiderUser.getEmail(), outsiderUser.getRole());
    }

    private User createUser(String email, String name) {
        return createUser(email, name, Role.DEVELOPER);
    }

    private User createUser(String email, String name, Role role) {
        User user = User.builder()
                .name(name)
                .email(email)
                .password("password")
                .role(role)
                .enabled(true)
                .build();
        return userRepository.save(user);
    }

    private Long extractIdFromResponse(String response) throws Exception {
        JsonNode node = objectMapper.readTree(response);
        // Response is wrapped in ApiResponse: {success: true, message: "...", data: {id: ...}}
        JsonNode dataNode = node.get("data");
        if (dataNode != null && dataNode.has("id")) {
            return dataNode.get("id").asLong();
        }
        // Fallback for direct id
        if (node.has("id")) {
            return node.get("id").asLong();
        }
        throw new IllegalStateException("Could not extract id from response: " + response);
    }

    private String createVulnerabilityRequestBody(Long projectId, String title, Long assignedToId) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"projectId\": ").append(projectId).append(",\n");
        sb.append("  \"title\": \"").append(title).append("\",\n");
        sb.append("  \"description\": \"Test Description\",\n");
        sb.append("  \"severity\": \"HIGH\",\n");
        if (assignedToId != null) {
            sb.append("  \"assignedToId\": ").append(assignedToId).append(",\n");
        }
        sb.append("  \"cvssScore\": 8.5,\n");
        sb.append("  \"cwe\": \"CWE-89\",\n");
        sb.append("  \"owaspCategory\": \"A03:2021-Injection\"\n");
        sb.append("}");
        return sb.toString();
    }

    // ============================================================
    // 1. VULNERABILITY NOTIFICATION INTEGRATION TESTS
    // ============================================================

    @Test
    void createVulnerability_withAssignee_createsAssignmentNotification() throws Exception {
        // Given: vulnerability created with assignee
        String requestBody = createVulnerabilityRequestBody(project.getId(), "Assigned Vulnerability", assigneeUser.getId());

        // When
        String response = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        // Extract vulnerability ID from response
        Long vulnId = extractIdFromResponse(response);

        // Then: VULNERABILITY_ASSIGNED notification persisted for assignee
        List<Notification> notifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(assigneeUser.getId());
        assertEquals(1, notifications.size());
        Notification n = notifications.get(0);
        assertEquals(NotificationType.VULNERABILITY_ASSIGNED, n.getType());
        assertEquals("You have been assigned to vulnerability: Assigned Vulnerability", n.getMessage());
        assertEquals("VULNERABILITY", n.getRelatedEntityType());
        assertEquals(vulnId, n.getRelatedEntityId());
    }

    @Test
    void createVulnerability_withoutAssignee_createsNoNotification() throws Exception {
        // Given
        String requestBody = createVulnerabilityRequestBody(project.getId(), "Unassigned Vulnerability", null);

        // When
        mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated());

        // Then: no notifications for anyone
        assertEquals(0, notificationRepository.count());
    }

    @Test
    void assignPreviouslyUnassignedVulnerability_createsAssignedNotification() throws Exception {
        // Given: vulnerability without assignee
        String requestBody = createVulnerabilityRequestBody(project.getId(), "Unassigned Vuln", null);
        String createResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(createResponse);

        // Clear notifications from creation (there should be none, but be safe)
        notificationRepository.deleteAll();

        // When: update vulnerability to assign it
        String updateBody = """
                {
                    "title": "Unassigned Vuln",
                    "description": "Test Description",
                    "severity": "HIGH",
                    "status": "OPEN",
                    "assignedToId": %d
                }
                """.formatted(assigneeUser.getId());

        mockMvc.perform(patch("/api/v1/vulnerability/{id}", vulnId)
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(updateBody))
                .andExpect(status().isOk());

        // Then: VULNERABILITY_ASSIGNED notification for new assignee
        List<Notification> notifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(assigneeUser.getId());
        assertEquals(1, notifications.size());
        Notification n = notifications.get(0);
        assertEquals(NotificationType.VULNERABILITY_ASSIGNED, n.getType());
        assertEquals("You have been assigned to vulnerability: Unassigned Vuln", n.getMessage());
        assertEquals(vulnId, n.getRelatedEntityId());
        assertEquals("VULNERABILITY", n.getRelatedEntityType());
    }

    @Test
    void reassignVulnerability_createsReassignedNotification() throws Exception {
        // Given: vulnerability assigned to assigneeUser
        String requestBody = createVulnerabilityRequestBody(project.getId(), "Assigned Vuln", assigneeUser.getId());
        String createResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(createResponse);

        // Clear notifications
        notificationRepository.deleteAll();

        // When: reassign to different user
        String updateBody = """
                {
                    "title": "Assigned Vuln",
                    "description": "Test Description",
                    "severity": "HIGH",
                    "status": "OPEN",
                    "assignedToId": %d
                }
                """.formatted(adminAssigneeUser.getId());

        mockMvc.perform(patch("/api/v1/vulnerability/{id}", vulnId)
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(updateBody))
                .andExpect(status().isOk());

        // Then: VULNERABILITY_REASSIGNED notification for NEW assignee only
        List<Notification> newAssigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminAssigneeUser.getId());
        assertEquals(1, newAssigneeNotifications.size());
        Notification n = newAssigneeNotifications.get(0);
        assertEquals(NotificationType.VULNERABILITY_REASSIGNED, n.getType());
        assertEquals("You have been assigned to vulnerability: Assigned Vuln", n.getMessage());

        // Previous assignee should NOT receive notification
        List<Notification> prevAssigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(assigneeUser.getId());
        assertEquals(0, prevAssigneeNotifications.size());
    }

    @Test
    void changeVulnerabilityStatus_createsStatusChangeNotification() throws Exception {
        // Given: vulnerability with assignee
        String requestBody = createVulnerabilityRequestBody(project.getId(), "Status Change Vuln", assigneeUser.getId());
        String createResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(createResponse);

        // Clear notifications from creation
        notificationRepository.deleteAll();

        // When: change status
        String updateBody = """
                {
                    "title": "Status Change Vuln",
                    "description": "Test Description",
                    "severity": "HIGH",
                    "status": "IN_PROGRESS",
                    "assignedToId": %d,
                    "changeReason": "Starting work"
                }
                """.formatted(assigneeUser.getId());

        mockMvc.perform(patch("/api/v1/vulnerability/{id}", vulnId)
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(updateBody))
                .andExpect(status().isOk());

        // Then: VULNERABILITY_STATUS_CHANGED for assignee AND project OWNER/ADMIN (excluding actor)
        List<Notification> assigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(assigneeUser.getId());
        assertEquals(1, assigneeNotifications.size());
        Notification n = assigneeNotifications.get(0);
        assertEquals(NotificationType.VULNERABILITY_STATUS_CHANGED, n.getType());
        assertEquals("Vulnerability 'Status Change Vuln' status changed from OPEN to IN_PROGRESS", n.getMessage());
        assertEquals(vulnId, n.getRelatedEntityId());
        assertEquals("VULNERABILITY", n.getRelatedEntityType());

        // Admin should receive (adminUser is not the actor)
        List<Notification> adminNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminUser.getId());
        assertEquals(1, adminNotifications.size());
        assertEquals(NotificationType.VULNERABILITY_STATUS_CHANGED, adminNotifications.get(0).getType());

        // adminAssigneeUser should receive (adminAssigneeUser is not the actor)
        List<Notification> adminAssigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminAssigneeUser.getId());
        assertEquals(1, adminAssigneeNotifications.size());
        assertEquals(NotificationType.VULNERABILITY_STATUS_CHANGED, adminAssigneeNotifications.get(0).getType());

        // Actor (ownerUser) should NOT receive notification even though they are project OWNER
        List<Notification> actorNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        assertEquals(0, actorNotifications.size());
    }

    @Test
    void changeVulnerabilityStatus_actorExcludedFromNotifications() throws Exception {
        // Given: vulnerability where current user is the assignee
        String requestBody = createVulnerabilityRequestBody(project.getId(), "Actor Assignee Vuln", ownerUser.getId());
        String createResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(createResponse);

        // Clear notifications
        notificationRepository.deleteAll();

        // When: change status (actor is owner, who is also assignee)
        String updateBody = """
                {
                    "title": "Actor Assignee Vuln",
                    "description": "Test Description",
                    "severity": "HIGH",
                    "status": "IN_PROGRESS",
                    "assignedToId": %d,
                    "changeReason": "Starting work"
                }
                """.formatted(ownerUser.getId());

        mockMvc.perform(patch("/api/v1/vulnerability/{id}", vulnId)
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(updateBody))
                .andExpect(status().isOk());

        // Then: actor (owner) should NOT receive notification even though they are assignee
        List<Notification> actorNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        // Actor is excluded, so should be 0
        assertEquals(0, actorNotifications.size());
    }

    @Test
    void changeVulnerabilityStatus_duplicateRecipientReceivesOne() throws Exception {
        // Given: vulnerability where assignee is also an admin
        String requestBody = createVulnerabilityRequestBody(project.getId(), "Duplicate Recipient Vuln", adminAssigneeUser.getId());
        String createResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(createResponse);

        // Clear notifications
        notificationRepository.deleteAll();

        // When: change status
        String updateBody = """
                {
                    "title": "Duplicate Recipient Vuln",
                    "description": "Test Description",
                    "severity": "HIGH",
                    "status": "IN_PROGRESS",
                    "assignedToId": %d,
                    "changeReason": "Starting work"
                }
                """.formatted(adminAssigneeUser.getId());

        mockMvc.perform(patch("/api/v1/vulnerability/{id}", vulnId)
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(updateBody))
                .andExpect(status().isOk());

        // Then: adminAssigneeUser qualifies as both assignee and admin - should receive only ONE
        List<Notification> notifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminAssigneeUser.getId());
        assertEquals(1, notifications.size());
        assertEquals(NotificationType.VULNERABILITY_STATUS_CHANGED, notifications.get(0).getType());
    }

    @Test
    void changeVulnerabilityStatus_noChange_createsNoNotification() throws Exception {
        // Given
        String requestBody = createVulnerabilityRequestBody(project.getId(), "No Change Vuln", assigneeUser.getId());
        String createResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(createResponse);

        notificationRepository.deleteAll();

        // When: update with same status
        String updateBody = """
                {
                    "title": "No Change Vuln",
                    "description": "Test Description",
                    "severity": "HIGH",
                    "status": "OPEN",
                    "assignedToId": %d
                }
                """.formatted(assigneeUser.getId());

        mockMvc.perform(patch("/api/v1/vulnerability/{id}", vulnId)
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(updateBody))
                .andExpect(status().isOk());

        // Then: no notifications
        assertEquals(0, notificationRepository.count());
    }

    // ============================================================
    // 2. INCIDENT NOTIFICATION INTEGRATION TESTS
    // ============================================================

    @Test
    void createIncident_createsNotificationsForAllRecipients() throws Exception {
        // Given: vulnerability with assignee
        String vulnRequestBody = createVulnerabilityRequestBody(project.getId(), "Incident Test Vuln", assigneeUser.getId());
        String vulnCreateResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(vulnRequestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(vulnCreateResponse);

        notificationRepository.deleteAll();

        // When: create incident assigned to adminUser
        String incidentBody = """
                {
                    "title": "Test Incident",
                    "description": "Incident Description",
                    "severity": "P1_CRITICAL",
                    "vulnerabilityId": %d,
                    "assignedToId": %d
                }
                """.formatted(vulnId, adminUser.getId());

        String incidentResponse = mockMvc.perform(post("/api/v1/incidents")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(incidentBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long incidentId = extractIdFromResponse(incidentResponse);

        // Then: INCIDENT_CREATED for incident assignee (adminUser)
        List<Notification> incidentAssigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminUser.getId());
        assertEquals(1, incidentAssigneeNotifications.size());
        Notification n = incidentAssigneeNotifications.get(0);
        assertEquals(NotificationType.INCIDENT_CREATED, n.getType());
        assertEquals("Incident 'Test Incident' created for vulnerability: Incident Test Vuln", n.getMessage());
        assertEquals(incidentId, n.getRelatedEntityId());
        assertEquals("INCIDENT", n.getRelatedEntityType());

        // Vulnerability assignee (assigneeUser) should also receive
        List<Notification> vulnAssigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(assigneeUser.getId());
        assertEquals(1, vulnAssigneeNotifications.size());
        assertEquals(NotificationType.INCIDENT_CREATED, vulnAssigneeNotifications.get(0).getType());

        // Project OWNER/ADMIN (adminUser, adminAssigneeUser) should receive
        // Note: adminUser is both incident assignee and admin - should receive only ONE
        // Note: ownerUser is the actor (creator) - should be excluded
        List<Notification> adminAssigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminAssigneeUser.getId());
        assertEquals(1, adminAssigneeNotifications.size());
        assertEquals(NotificationType.INCIDENT_CREATED, adminAssigneeNotifications.get(0).getType());

        // Actor (ownerUser) should NOT receive notification even though they are project OWNER
        List<Notification> actorNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        assertEquals(0, actorNotifications.size());
    }

    @Test
    void createIncident_actorExcludedFromNotifications() throws Exception {
        // Given: vulnerability with assignee
        String vulnRequestBody = createVulnerabilityRequestBody(project.getId(), "Actor Incident Vuln", assigneeUser.getId());
        String vulnCreateResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(vulnRequestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(vulnCreateResponse);

        notificationRepository.deleteAll();

        // When: create incident where actor (owner) is also the incident assignee
        String incidentBody = """
                {
                    "title": "Actor Incident",
                    "description": "Incident Description",
                    "severity": "P1_CRITICAL",
                    "vulnerabilityId": %d,
                    "assignedToId": %d
                }
                """.formatted(vulnId, ownerUser.getId());

        mockMvc.perform(post("/api/v1/incidents")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(incidentBody))
                .andExpect(status().isCreated());

        // Then: actor (ownerUser) should NOT receive notification
        List<Notification> actorNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        assertEquals(0, actorNotifications.size());
    }

    // ============================================================
    // 3. VULNERABILITY COMMENT NOTIFICATION INTEGRATION TESTS
    // ============================================================

    @Test
    void createComment_createsNotificationsForAssigneeAndAdmins() throws Exception {
        // Given: vulnerability with assignee
        String vulnRequestBody = createVulnerabilityRequestBody(project.getId(), "Comment Test Vuln", assigneeUser.getId());
        String vulnCreateResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(vulnRequestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(vulnCreateResponse);

        notificationRepository.deleteAll();

        // When: create comment as memberUser
        String commentBody = """
                {
                    "content": "This is a test comment"
                }
                """;

        mockMvc.perform(post("/api/v1/vulnerability/{vulnerabilityId}/comments", vulnId)
                        .header("Authorization", "Bearer " + tokenMember)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(commentBody))
                .andExpect(status().isCreated());

        // Then: vulnerability assignee (assigneeUser) receives COMMENT_ADDED
        List<Notification> assigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(assigneeUser.getId());
        assertEquals(1, assigneeNotifications.size());
        Notification n = assigneeNotifications.get(0);
        assertEquals(NotificationType.COMMENT_ADDED, n.getType());
        assertEquals("New comment added to vulnerability: Comment Test Vuln", n.getMessage());
        assertEquals(vulnId, n.getRelatedEntityId());
        assertEquals("VULNERABILITY", n.getRelatedEntityType());
        assertFalse(n.getMessage().contains("This is a test comment")); // message doesn't expose full comment

        // Project OWNER/ADMIN receive it
        List<Notification> ownerNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        assertEquals(1, ownerNotifications.size());
        assertEquals(NotificationType.COMMENT_ADDED, ownerNotifications.get(0).getType());

        List<Notification> adminNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminUser.getId());
        assertEquals(1, adminNotifications.size());
        assertEquals(NotificationType.COMMENT_ADDED, adminNotifications.get(0).getType());

        List<Notification> adminAssigneeNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(adminAssigneeUser.getId());
        assertEquals(1, adminAssigneeNotifications.size());
        assertEquals(NotificationType.COMMENT_ADDED, adminAssigneeNotifications.get(0).getType());
    }

    @Test
    void createComment_authorDoesNotReceiveNotification() throws Exception {
        // Given
        String vulnRequestBody = createVulnerabilityRequestBody(project.getId(), "Author Comment Vuln", assigneeUser.getId());
        String vulnCreateResponse = mockMvc.perform(post("/api/v1/vulnerability")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(vulnRequestBody))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();

        Long vulnId = extractIdFromResponse(vulnCreateResponse);

        notificationRepository.deleteAll();

        // When: create comment as assigneeUser (who is also the assignee)
        String commentBody = """
                {
                    "content": "Comment from assignee"
                }
                """;

        mockMvc.perform(post("/api/v1/vulnerability/{vulnerabilityId}/comments", vulnId)
                        .header("Authorization", "Bearer " + tokenAssignee)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(commentBody))
                .andExpect(status().isCreated());

        // Then: author (assigneeUser) does NOT receive notification
        List<Notification> authorNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(assigneeUser.getId());
        assertEquals(0, authorNotifications.size());

        // But OWNER/ADMIN should still receive
        List<Notification> ownerNotifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        assertEquals(1, ownerNotifications.size());
    }

    // ============================================================
    // 4. ORGANIZATION MEMBERSHIP NOTIFICATION INTEGRATION TESTS
    // ============================================================

    @Test
    void addOrganizationMember_createsNotificationForNewMember() throws Exception {
        // Given: new user to add (not yet a member of the organization)
        User newUser = createUser("neworgmember@test.com", "New Org Member");
        // Do NOT add them as a member yet - the API call will do that

        notificationRepository.deleteAll();

        // When: owner adds new member
        String requestBody = """
                {
                    "userId": %d,
                    "role": "MEMBER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/organizations/{organizationId}/members", org.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk());

        // Then: new member receives ORGANIZATION_MEMBER_ADDED
        List<Notification> notifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(newUser.getId());
        assertEquals(1, notifications.size());
        Notification n = notifications.get(0);
        assertEquals(NotificationType.ORGANIZATION_MEMBER_ADDED, n.getType());
        assertEquals("You have been added to organization: Test Organization", n.getMessage());
        assertEquals(org.getId(), n.getRelatedEntityId());
        assertEquals("ORGANIZATION", n.getRelatedEntityType());
    }

    @Test
    void addOrganizationMember_selfAddition_createsNoNotification() throws Exception {
        // Given: owner is already an OWNER in the organization
        // Trying to add themselves again should result in Conflict (409)
        notificationRepository.deleteAll();

        String requestBody = """
                {
                    "userId": %d,
                    "role": "ADMIN"
                }
                """.formatted(ownerUser.getId());

        // When: owner tries to add themselves (duplicate membership)
        mockMvc.perform(post("/api/v1/organizations/{organizationId}/members", org.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isConflict());

        // Then: no notification created for duplicate/self-addition
        List<Notification> notifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        assertEquals(0, notifications.size());
    }

    @Test
    void addOrganizationMember_duplicateMembership_createsNoNotification() throws Exception {
        // Given: memberUser is already a member
        notificationRepository.deleteAll();

        String requestBody = """
                {
                    "userId": %d,
                    "role": "ADMIN"
                }
                """.formatted(memberUser.getId());

        // When: try to add existing member
        mockMvc.perform(post("/api/v1/organizations/{organizationId}/members", org.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isConflict());

        // Then: no notification created
        assertEquals(0, notificationRepository.count());
    }

    // ============================================================
    // 5. PROJECT MEMBERSHIP NOTIFICATION INTEGRATION TESTS
    // ============================================================

    @Test
    void addProjectMember_createsNotificationForNewMember() throws Exception {
        // Given: new user in organization
        User newUser = createUser("newprojmember@test.com", "New Project Member");
        orgMembershipRepository.save(OrganizationMembership.builder()
                .user(newUser)
                .organization(org)
                .role(OrganizationRole.MEMBER)
                .build());

        notificationRepository.deleteAll();

        // When: owner adds new member to project
        String requestBody = """
                {
                    "userId": %d,
                    "role": "DEVELOPER"
                }
                """.formatted(newUser.getId());

        mockMvc.perform(post("/api/v1/projects/{projectId}/members", project.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isOk());

        // Then: new member receives PROJECT_MEMBER_ADDED
        List<Notification> notifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(newUser.getId());
        assertEquals(1, notifications.size());
        Notification n = notifications.get(0);
        assertEquals(NotificationType.PROJECT_MEMBER_ADDED, n.getType());
        assertEquals("You have been added to project: Test Project", n.getMessage());
        assertEquals(project.getId(), n.getRelatedEntityId());
        assertEquals("PROJECT", n.getRelatedEntityType());
    }

    @Test
    void addProjectMember_selfAddition_createsNoNotification() throws Exception {
        // Given: owner is already a project OWNER
        // Trying to add themselves again should result in Conflict (409)
        notificationRepository.deleteAll();

        String requestBody = """
                {
                    "userId": %d,
                    "role": "ADMIN"
                }
                """.formatted(ownerUser.getId());

        // When: owner tries to add themselves (duplicate membership)
        mockMvc.perform(post("/api/v1/projects/{projectId}/members", project.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isConflict());

        // Then: no notification created for duplicate/self-addition
        List<Notification> notifications = notificationRepository.findByUserIdOrderByCreatedAtDesc(ownerUser.getId());
        assertEquals(0, notifications.size());
    }

    @Test
    void addProjectMember_duplicateMembership_createsNoNotification() throws Exception {
        // Given: memberUser is already a project member
        notificationRepository.deleteAll();

        String requestBody = """
                {
                    "userId": %d,
                    "role": "ADMIN"
                }
                """.formatted(memberUser.getId());

        mockMvc.perform(post("/api/v1/projects/{projectId}/members", project.getId())
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isConflict());

        // Then: no notification
        assertEquals(0, notificationRepository.count());
    }

    @Test
    void createProject_bootstrapOwnerMembership_createsNoNotification() throws Exception {
        // Given
        notificationRepository.deleteAll();

        // When: create new project (auto-adds creator as OWNER via addMemberInternal)
        String requestBody = """
                {
                    "name": "Bootstrap Project",
                    "description": "Test",
                    "applicationUrl": "https://bootstrap.test",
                    "organizationId": %d
                }
                """.formatted(org.getId());

        mockMvc.perform(post("/api/v1/projects")
                        .header("Authorization", "Bearer " + tokenOwner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(requestBody))
                .andExpect(status().isCreated());

        // Then: no notification for bootstrap OWNER membership
        assertEquals(0, notificationRepository.count());
    }

    // ============================================================
    // 6. TRANSACTIONAL ROLLBACK INTEGRATION TEST
    // ============================================================

    @Autowired
    private TransactionTemplate transactionTemplate;

    @Autowired
    private OrganizationMembershipService organizationMembershipService;

    @Test
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @DirtiesContext
    void addOrganizationMember_notificationFailure_rollsBackMembership() throws Exception {
        // This test genuinely exercises transactional rollback by causing a real
        // database FK constraint violation during notification persistence.
        // It runs without a test-level transaction (NOT_SUPPORTED) so we can:
        // 1. Set up test data
        // 2. Execute the service operation in a REQUIRES_NEW transaction
        // 3. Catch the propagated database exception
        // 4. Verify rollback in a separate transaction

        // Given: a user not yet in the organization, with email that triggers the proxy
        User newUser = transactionTemplate.execute(status -> {
            User u = User.builder()
                    .name("Rollback Force User")
                    .email("rollback-force@test.com")
                    .password("password")
                    .role(Role.DEVELOPER)
                    .enabled(true)
                    .build();
            return userRepository.save(u);
        });

        Long newUserId = newUser.getId();

        // Verify preconditions in a separate read transaction
        transactionTemplate.execute(status -> {
            assertFalse(orgMembershipRepository.existsByUserIdAndOrganizationId(newUserId, org.getId()));
            return null;
        });

        // When: add member via service in a new transaction
        // The service method addMember() is @Transactional, so it will run in its own transaction
        // because the test method has NOT_SUPPORTED propagation
        boolean exceptionThrown = false;
        try {
            transactionTemplate.execute(status -> {
                // Call the service directly to test the transactional boundary
                // Using the service ensures we test the real @Transactional method
                organizationMembershipService.addMember(org.getId(),
                        new com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest(newUserId, com.secureflow.secureflow_backend.organization.entity.OrganizationRole.MEMBER),
                        ownerUser.getId());
                return null;
            });
        } catch (Exception e) {
            // Expected: the proxy causes a real FK violation which propagates as a PersistenceException
            exceptionThrown = true;
            Throwable cause = e.getCause();
            // Verify it's a database-level constraint violation (H2: Referential integrity constraint violation)
            assertNotNull(cause);
            String causeMessage = cause.getMessage().toLowerCase();
            assertTrue(causeMessage.contains("referential integrity") || causeMessage.contains("foreign key") || causeMessage.contains("constraint"),
                    "Expected database FK constraint violation, got: " + cause.getMessage());
        }

        // Then: exception was propagated
        assertTrue(exceptionThrown, "Expected database exception to be thrown and propagated");

        // Verify rollback: membership does not exist (in a new transaction)
        transactionTemplate.execute(status -> {
            assertFalse(orgMembershipRepository.existsByUserIdAndOrganizationId(newUserId, org.getId()),
                    "OrganizationMembership should have been rolled back");
            return null;
        });

        // Verify rollback: notification does not exist (in a new transaction)
        transactionTemplate.execute(status -> {
            assertEquals(0, notificationRepository.count(),
                    "Notification should have been rolled back");
            return null;
        });
    }
}