package com.secureflow.secureflow_backend.report.controller;

import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatus;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import com.itextpdf.text.pdf.PdfReader;
import com.itextpdf.text.pdf.parser.PdfTextExtractor;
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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.List;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class ReportControllerOrgIntegrationTest {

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
    private IncidentRepository incidentRepository;

    private User userA;
    private User userB;
    private User devUser;
    private Organization orgA;
    private Organization orgB;
    private Project projectA;
    private Project projectB;
    private String tokenUserA;
    private String tokenUserB;
    private String tokenDev;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(webApplicationContext)
                .apply(SecurityMockMvcConfigurers.springSecurity())
                .build();

        // Clean up
        incidentRepository.deleteAll();
        vulnerabilityRepository.deleteAll();
        projectMembershipRepository.deleteAll();
        projectRepository.deleteAll();
        orgMembershipRepository.deleteAll();
        organizationRepository.deleteAll();
        userRepository.deleteAll();

        // Create users
        userA = User.builder()
                .name("User A")
                .email("userA@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        userA = userRepository.save(userA);

        userB = User.builder()
                .name("User B")
                .email("userB@test.com")
                .password("password")
                .role(Role.ADMIN)
                .enabled(true)
                .build();
        userB = userRepository.save(userB);

        devUser = User.builder()
                .name("Dev User")
                .email("dev@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();
        devUser = userRepository.save(devUser);

        // Create organizations
        orgA = Organization.builder()
                .name("Org A")
                .email("orga@test.com")
                .build();
        orgA = organizationRepository.save(orgA);

        orgB = Organization.builder()
                .name("Org B")
                .email("orgb@test.com")
                .build();
        orgB = organizationRepository.save(orgB);

        // Add organization memberships
        OrganizationMembership membershipA = OrganizationMembership.builder()
                .user(userA)
                .organization(orgA)
                .role(OrganizationRole.OWNER)
                .build();
        orgMembershipRepository.save(membershipA);

        OrganizationMembership membershipB = OrganizationMembership.builder()
                .user(userB)
                .organization(orgB)
                .role(OrganizationRole.OWNER)
                .build();
        orgMembershipRepository.save(membershipB);

        // Create projects
        projectA = Project.builder()
                .name("Project A")
                .description("Project A description")
                .applicationUrl("https://project-a.example.com")
                .organization(orgA)
                .build();
        projectA = projectRepository.save(projectA);

        projectB = Project.builder()
                .name("Project B")
                .description("Project B description")
                .applicationUrl("https://project-b.example.com")
                .organization(orgB)
                .build();
        projectB = projectRepository.save(projectB);

        // Add project memberships
        ProjectMembership pmA = ProjectMembership.builder()
                .user(userA)
                .project(projectA)
                .role(ProjectRole.OWNER)
                .build();
        projectMembershipRepository.save(pmA);

        ProjectMembership pmB = ProjectMembership.builder()
                .user(userB)
                .project(projectB)
                .role(ProjectRole.OWNER)
                .build();
        projectMembershipRepository.save(pmB);

        // Generate tokens
        tokenUserA = jwtUtil.generateToken(userA.getId(), userA.getEmail(), userA.getRole());
        tokenUserB = jwtUtil.generateToken(userB.getId(), userB.getEmail(), userB.getRole());
        tokenDev = jwtUtil.generateToken(devUser.getId(), devUser.getEmail(), devUser.getRole());
    }

    private void createTestVulnerabilitiesAndIncidents(Project project, int criticalCount, int highCount, int mediumCount, int lowCount, int totalIncidents, int openIncidents, int resolvedIncidents) {
        // Create vulnerabilities and store them for incident references
        List<Vulnerability> vulns = new java.util.ArrayList<>();

        for (int i = 0; i < criticalCount; i++) {
            Vulnerability vuln = Vulnerability.builder()
                    .title("Vuln Critical " + i)
                    .description("Critical vulnerability")
                    .severity(Severity.CRITICAL)
                    .status(VulnerabilityStatus.OPEN)
                    .project(project)
                    .createdAt(LocalDateTime.of(2026, 1, 15 + i, 10, 0))
                    .build();
            vulnerabilityRepository.save(vuln);
            vulns.add(vuln);
        }
        for (int i = 0; i < highCount; i++) {
            Vulnerability vuln = Vulnerability.builder()
                    .title("Vuln High " + i)
                    .description("High vulnerability")
                    .severity(Severity.HIGH)
                    .status(VulnerabilityStatus.OPEN)
                    .project(project)
                    .createdAt(LocalDateTime.of(2026, 1, 25 + i, 10, 0))
                    .build();
            vulnerabilityRepository.save(vuln);
            vulns.add(vuln);
        }
        for (int i = 0; i < mediumCount; i++) {
            Vulnerability vuln = Vulnerability.builder()
                    .title("Vuln Medium " + i)
                    .description("Medium vulnerability")
                    .severity(Severity.MEDIUM)
                    .status(VulnerabilityStatus.RESOLVED)
                    .project(project)
                    .createdAt(LocalDateTime.of(2026, 2, 14 + i, 10, 0))
                    .resolvedAt(LocalDateTime.of(2026, 2, 19 + i, 10, 0))
                    .build();
            vulnerabilityRepository.save(vuln);
            vulns.add(vuln);
        }
        for (int i = 0; i < lowCount; i++) {
            Vulnerability vuln = Vulnerability.builder()
                    .title("Vuln Low " + i)
                    .description("Low vulnerability")
                    .severity(Severity.LOW)
                    .status(VulnerabilityStatus.OPEN)
                    .project(project)
                    .createdAt(LocalDateTime.of(2026, 3, 16 + i, 10, 0))
                    .build();
            vulnerabilityRepository.save(vuln);
            vulns.add(vuln);
        }

        // Create incidents, referencing vulnerabilities
        for (int i = 0; i < totalIncidents; i++) {
            // Use a vulnerability from the stored list (cycle through if more incidents than vulns)
            Vulnerability vuln = vulns.isEmpty() ? null : vulns.get(i % vulns.size());
            Incident incident = Incident.builder()
                    .title("Incident " + i)
                    .description("Incident description")
                    .severity(IncidentSeverity.P2_HIGH)
                    .status(i < openIncidents ? IncidentStatus.OPEN : IncidentStatus.RESOLVED)
                    .vulnerability(vuln)
                    .createdAt(LocalDateTime.of(2026, 1, 17 + i, 10, 0))
                    .build();
            incidentRepository.save(incident);
        }
    }

    @Test
    void generateOrganizationReport_memberCanRetrieveReport() throws Exception {
        // User A is member of orgA - set up data in orgA's project
        createTestVulnerabilitiesAndIncidents(projectA, 1, 1, 1, 1, 4, 2, 2);

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.organizationName").value("Org A"))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(4))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.totalIncidents").value(4))
                .andExpect(jsonPath("$.data.openIncidents").value(2))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(2))
                .andExpect(jsonPath("$.data.riskScore").value(91.0))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").isNumber())
                .andExpect(jsonPath("$.data.incidentMttrHours").isNumber());
    }

    @Test
    void generateOrganizationReport_nonMemberReceives403() throws Exception {
        // User A is NOT a member of orgB - should receive 403
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Forbidden"))
                .andExpect(jsonPath("$.message").value("You do not have access to this organization's reports"));
    }

    @Test
    void generateOrganizationReport_globalAdminWithoutMembershipReceives403() throws Exception {
        // User A is an ADMIN but not a member of orgB - should receive 403
        // This tests that even a global ADMIN cannot bypass organization membership
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Forbidden"))
                .andExpect(jsonPath("$.message").value("You do not have access to this organization's reports"));
    }

    @Test
    void generateOrganizationReport_crossOrganizationDataIsolation() throws Exception {
        // Set up data in both organizations
        createTestVulnerabilitiesAndIncidents(projectA, 1, 0, 0, 0, 1, 1, 0);
        createTestVulnerabilitiesAndIncidents(projectB, 0, 1, 0, 0, 1, 0, 1);

        // User A (member of orgA) requests orgA report - should only see orgA's data
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.organizationName").value("Org A"))
                .andExpect(jsonPath("$.data.totalProjects").value(1))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1));

        // User A requests orgB report - should NOT see orgB's data (cross-org isolation)
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Forbidden"));
    }

    @Test
    void generateOrganizationReport_organizationWithNoProjectsReturnsZeroMetrics() throws Exception {
        // Create an organization with no projects to verify zero-metrics response
        Organization orgC = Organization.builder()
                .name("Org C")
                .email("orgc@test.com")
                .build();
        orgC = organizationRepository.save(orgC);

        // Add userB as member of orgC so authentication with tokenUserB succeeds
        OrganizationMembership membershipC = OrganizationMembership.builder()
                .user(userB)
                .organization(orgC)
                .role(OrganizationRole.OWNER)
                .build();
        orgMembershipRepository.save(membershipC);

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgC.getId())
                        .header("Authorization", "Bearer " + tokenUserB)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.organizationName").value("Org C"))
                .andExpect(jsonPath("$.data.totalProjects").value(0))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.totalIncidents").value(0))
                .andExpect(jsonPath("$.data.openIncidents").value(0))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(0))
                .andExpect(jsonPath("$.data.riskScore").value(100.0))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(0.0))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(0.0));
    }

    @Test
    void generateOrganizationReport_aggregationAcrossMultipleProjects() throws Exception {
        // Create a second project in orgA
        Project projectA2 = Project.builder()
                .name("Project A2")
                .description("Project A2 description")
                .applicationUrl("https://project-a2.example.com")
                .organization(orgA)
                .build();
        projectA2 = projectRepository.save(projectA2);

        // Add userA as member of projectA2
        ProjectMembership pmA2 = ProjectMembership.builder()
                .user(userA)
                .project(projectA2)
                .role(ProjectRole.OWNER)
                .build();
        projectMembershipRepository.save(pmA2);

        // Set up vulnerabilities in projectA2
        Vulnerability vulnA2 = Vulnerability.builder()
                .title("Vuln A2 Critical")
                .description("Critical vuln in A2")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA2)
                .createdAt(LocalDateTime.of(2026, 1, 30, 10, 0))
                .build();
        vulnerabilityRepository.save(vulnA2);

        // User A requests orgA report - should aggregate both projects
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.organizationName").value("Org A"))
                .andExpect(jsonPath("$.data.totalProjects").value(2))
                // Aggregated: projectA has 0 vulns + projectA2 has 1 critical = 1 total
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1));
    }

    @Test
    void generateOrganizationReport_dateRangeFiltering() throws Exception {
        // Set up vulnerabilities with different dates in orgA's project
        createTestVulnerabilitiesAndIncidents(projectA, 2, 1, 1, 1, 4, 2, 2);

        // Date range: Jan 1 to Jan 31 (should include vulnerabilities created in January)
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.organizationName").value("Org A"))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(3)) // Only vulns created in Jan
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(2)) // 2 criticals: Jan 15 and 16
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1)) // 1 high: Jan 25
                .andExpect(jsonPath("$.data.riskScore").value(87.0)); // 100 - (2*5 + 1*3) = 87
    }

    @Test
    void generateOrganizationReport_roleRestrictionsIntact() throws Exception {
        // DEVELOPER role is not authorized for report endpoints
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenDev)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenDev)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());
    }

    @Test
    void generateOrganizationReport_onlyStartDate_returnsValidationError() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 1, 0, 0, 0, 1, 1, 0);

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void generateOrganizationReport_onlyEndDate_returnsValidationError() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 1, 0, 0, 0, 1, 1, 0);

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void generateOrganizationReport_startDateAfterEndDate_returnsValidationError() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 1, 0, 0, 0, 1, 1, 0);

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("startDate must not be after endDate"));
    }

    @Test
    void generateOrganizationReport_invalidDateFormat_returnsBadRequest() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 1, 0, 0, 0, 1, 1, 0);

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "not-a-date")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"));
    }

    // ===== Organization PDF Export (Task 9.7B) =====

    @Test
    void downloadOrganizationPdf_memberCanRetrievePdf() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 1, 1, 1, 1, 4, 2, 2);

        var mvcResult = mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(result -> org.junit.jupiter.api.Assertions.assertEquals(
                        MediaType.APPLICATION_PDF_VALUE,
                        result.getResponse().getContentType()
                ))
                .andExpect(resp -> org.junit.jupiter.api.Assertions.assertTrue(
                        resp.getResponse().getHeader("Content-Disposition").contains("attachment; filename=organization-report.pdf")
                ))
                .andReturn();

        byte[] pdf = mvcResult.getResponse().getContentAsByteArray();
        org.junit.jupiter.api.Assertions.assertTrue(
                new String(pdf, StandardCharsets.UTF_8).startsWith("%PDF-")
        );
        String pdfText = extractPdfText(pdf);
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Organization: Org A"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Total Projects: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Risk Score: 91.0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Critical: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("High: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Medium: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Low: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Total Incidents: 4"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Open Incidents: 2"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Resolved Incidents: 2"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Vulnerability MTTR Hours: 120.0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Incident MTTR Hours: 0.0"));
    }

    @Test
    void downloadOrganizationPdf_nonMemberReceives403() throws Exception {
        // User A is NOT a member of orgB - should receive 403
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Forbidden"))
                .andExpect(jsonPath("$.message").value("You do not have access to this organization's reports"));
    }

    @Test
    void downloadOrganizationPdf_globalAdminWithoutMembershipReceives403() throws Exception {
        // User A is a global ADMIN but not a member of orgB - should receive 403
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Forbidden"))
                .andExpect(jsonPath("$.message").value("You do not have access to this organization's reports"));
    }

    @Test
    void downloadOrganizationPdf_crossOrganizationDataIsolation() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 1, 0, 0, 0, 1, 1, 0);
        createTestVulnerabilitiesAndIncidents(projectB, 0, 1, 0, 0, 1, 0, 1);

        // User A (member of orgA) requests orgA pdf - should only see orgA's data
        var result = mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA))
                .andExpect(status().isOk())
                .andReturn();

        byte[] pdf = result.getResponse().getContentAsByteArray();
        String pdfText = extractPdfText(pdf);
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Organization: Org A"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Critical: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("High: 0"));

        // User A requests orgB pdf - should NOT see orgB's data (cross-org isolation)
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgB.getId())
                        .header("Authorization", "Bearer " + tokenUserA))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Forbidden"));
    }

    @Test
    void downloadOrganizationPdf_organizationWithNoProjectsReturnsValidPdf() throws Exception {
        Organization orgC = Organization.builder()
                .name("Org C")
                .email("orgc@test.com")
                .build();
        orgC = organizationRepository.save(orgC);

        // Add userB as member of orgC so authentication with tokenUserB succeeds
        OrganizationMembership membershipC = OrganizationMembership.builder()
                .user(userB)
                .organization(orgC)
                .role(OrganizationRole.OWNER)
                .build();
        orgMembershipRepository.save(membershipC);

        var result = mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgC.getId())
                        .header("Authorization", "Bearer " + tokenUserB))
                .andExpect(status().isOk())
                .andReturn();

        byte[] pdf = result.getResponse().getContentAsByteArray();
        org.junit.jupiter.api.Assertions.assertTrue(
                new String(pdf, StandardCharsets.UTF_8).startsWith("%PDF-")
        );
        String pdfText = extractPdfText(pdf);
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Organization: Org C"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Total Projects: 0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Risk Score: 100.0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Vulnerability MTTR Hours: 0.0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Incident MTTR Hours: 0.0"));
    }

    @Test
    void downloadOrganizationPdf_dateRangeFiltering() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 2, 1, 1, 1, 4, 2, 2);

        var result = mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andReturn();

        byte[] pdf = result.getResponse().getContentAsByteArray();
        String pdfText = extractPdfText(pdf);
        // Jan range: 2 criticals + 1 high = 3 vulns; medium/low excluded
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Critical: 2"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("High: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Medium: 0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Low: 0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Total Projects: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Risk Score: 87.0"));
    }

    @Test
    void downloadOrganizationPdf_roleRestrictionsIntact() throws Exception {
        // DEVELOPER role is not authorized for the organization PDF endpoint
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenDev))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenDev)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31"))
                .andExpect(status().isForbidden());
    }

    @Test
    void downloadOrganizationPdf_onlyStartDate_returnsValidationError() throws Exception {
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void downloadOrganizationPdf_onlyEndDate_returnsValidationError() throws Exception {
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void downloadOrganizationPdf_startDateAfterEndDate_returnsValidationError() throws Exception {
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("startDate must not be after endDate"));
    }

    @Test
    void downloadOrganizationPdf_invalidDateFormat_returnsBadRequest() throws Exception {
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "not-a-date")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"));
    }

    @Test
    void downloadOrganizationPdf_aggregationAcrossMultipleProjects() throws Exception {
        // Create a second project in orgA
        Project projectA2 = Project.builder()
                .name("Project A2")
                .description("Project A2 description")
                .applicationUrl("https://project-a2.example.com")
                .organization(orgA)
                .build();
        projectA2 = projectRepository.save(projectA2);

        // Add userA as member of projectA2
        ProjectMembership pmA2 = ProjectMembership.builder()
                .user(userA)
                .project(projectA2)
                .role(ProjectRole.OWNER)
                .build();
        projectMembershipRepository.save(pmA2);

        // Set up a critical vulnerability in projectA2
        Vulnerability vulnA2 = Vulnerability.builder()
                .title("Vuln A2 Critical")
                .description("Critical vuln in A2")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA2)
                .createdAt(LocalDateTime.of(2026, 1, 30, 10, 0))
                .build();
        vulnerabilityRepository.save(vulnA2);

        var result = mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA))
                .andExpect(status().isOk())
                .andReturn();

        byte[] pdf = result.getResponse().getContentAsByteArray();
        String pdfText = extractPdfText(pdf);
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Total Projects: 2"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Critical: 1"));
    }

    @Test
    void downloadOrganizationPdf_jsonAndPdfUseConsistentData() throws Exception {
        createTestVulnerabilitiesAndIncidents(projectA, 1, 1, 1, 1, 4, 2, 2);

        // JSON report
        mockMvc.perform(get("/api/v1/reports/organization/{organizationId}", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(4))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.totalIncidents").value(4))
                .andExpect(jsonPath("$.data.openIncidents").value(2))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(2))
                .andExpect(jsonPath("$.data.riskScore").value(91.0))
                .andReturn();

        // PDF report for the same organization data
        var result = mockMvc.perform(get("/api/v1/reports/organization/{organizationId}/pdf", orgA.getId())
                        .header("Authorization", "Bearer " + tokenUserA))
                .andExpect(status().isOk())
                .andReturn();

        byte[] pdf = result.getResponse().getContentAsByteArray();
        String pdfText = extractPdfText(pdf);
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Critical: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("High: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Medium: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Low: 1"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Total Incidents: 4"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Open Incidents: 2"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Resolved Incidents: 2"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Risk Score: 91.0"));
        org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Vulnerability MTTR Hours: 120.0"));
    }

    private String extractPdfText(byte[] pdf) throws IOException {
        PdfReader reader = new PdfReader(pdf);
        try {
            return PdfTextExtractor.getTextFromPage(reader, 1);
        } finally {
            reader.close();
        }
    }
}