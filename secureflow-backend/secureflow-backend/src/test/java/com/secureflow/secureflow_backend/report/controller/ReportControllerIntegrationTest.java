package com.secureflow.secureflow_backend.report.controller;

import com.secureflow.secureflow_backend.config.TestJwtUtil;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.vulnerability.entity.Severity;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.entity.VulnerabilityStatus;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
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

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@ActiveProfiles("test")
@Transactional
class ReportControllerIntegrationTest {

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

    private void createTestData() {
        // Project A vulnerabilities
        Vulnerability vuln1 = Vulnerability.builder()
                .title("Vuln 1 - Critical")
                .description("Critical vulnerability")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(LocalDateTime.of(2026, 1, 15, 10, 0)) // Jan 15
                .build();
        vulnerabilityRepository.save(vuln1);

        Vulnerability vuln2 = Vulnerability.builder()
                .title("Vuln 2 - High")
                .description("High vulnerability")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(LocalDateTime.of(2026, 1, 25, 10, 0)) // Jan 25
                .build();
        vulnerabilityRepository.save(vuln2);

        Vulnerability vuln3 = Vulnerability.builder()
                .title("Vuln 3 - Medium")
                .description("Medium vulnerability")
                .severity(Severity.MEDIUM)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(LocalDateTime.of(2026, 2, 14, 10, 0)) // Feb 14
                .resolvedAt(LocalDateTime.of(2026, 2, 19, 10, 0))
                .build();
        vulnerabilityRepository.save(vuln3);

        Vulnerability vuln4 = Vulnerability.builder()
                .title("Vuln 4 - Low")
                .description("Low vulnerability")
                .severity(Severity.LOW)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(LocalDateTime.of(2026, 3, 16, 10, 0)) // Mar 16
                .build();
        vulnerabilityRepository.save(vuln4);

        // Project B vulnerability
        Vulnerability vuln5 = Vulnerability.builder()
                .title("Vuln 5 - Critical")
                .description("Critical vulnerability in project B")
                .severity(Severity.CRITICAL)
                .status(VulnerabilityStatus.OPEN)
                .project(projectB)
                .createdAt(LocalDateTime.of(2026, 1, 20, 10, 0)) // Jan 20
                .build();
        vulnerabilityRepository.save(vuln5);

        // Incidents for Project A
        Incident incident1 = Incident.builder()
                .title("Incident 1")
                .description("Open incident")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln1)
                .createdAt(LocalDateTime.of(2026, 1, 17, 10, 0)) // Jan 17
                .build();
        incidentRepository.save(incident1);

        Incident incident2 = Incident.builder()
                .title("Incident 2")
                .description("Resolved incident")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln2)
                .createdAt(LocalDateTime.of(2026, 1, 27, 10, 0)) // Jan 27
                .resolvedAt(LocalDateTime.of(2026, 1, 30, 10, 0))
                .build();
        incidentRepository.save(incident2);

        Incident incident3 = Incident.builder()
                .title("Incident 3")
                .description("Open incident in Feb")
                .severity(IncidentSeverity.P4_LOW)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln3)
                .createdAt(LocalDateTime.of(2026, 2, 16, 10, 0)) // Feb 16
                .build();
        incidentRepository.save(incident3);

        Incident incident4 = Incident.builder()
                .title("Incident 4")
                .description("Resolved incident in March")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln4)
                .createdAt(LocalDateTime.of(2026, 3, 18, 10, 0)) // Mar 18
                .resolvedAt(LocalDateTime.of(2026, 3, 21, 10, 0))
                .build();
        incidentRepository.save(incident4);

        // Incident for Project B
        Incident incident5 = Incident.builder()
                .title("Incident 5")
                .description("Open incident in project B")
                .severity(IncidentSeverity.P1_CRITICAL)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln5)
                .createdAt(LocalDateTime.of(2026, 1, 22, 10, 0)) // Jan 22
                .build();
        incidentRepository.save(incident5);
    }

    @Test
    void generateReport_withoutDates_returnsAllMetrics() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.projectName").value("Project A"))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(4))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.totalIncidents").value(4))
                .andExpect(jsonPath("$.data.openIncidents").value(2))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(2))
                .andExpect(jsonPath("$.data.riskScore").value(91.0));
    }

    @Test
    void generateReport_withValidDateRange_filtersVulnerabilityMetrics() throws Exception {
        createTestData();

        // Date range: Jan 1 to Jan 31 (includes vuln1, vuln2; excludes vuln3, vuln4)
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(2))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(0));
    }

    @Test
    void generateReport_withValidDateRange_filtersIncidentMetrics() throws Exception {
        createTestData();

        // Date range: Jan 1 to Jan 31 (includes incident1, incident2; excludes incident3, incident4)
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalIncidents").value(2))
                .andExpect(jsonPath("$.data.openIncidents").value(1))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(1));
    }

    @Test
    void generateReport_startDateBoundary_included() throws Exception {
        createTestData();

        // vuln1 created at Jan 15 10:00 - should be included when range is exactly Jan 15
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-15")
                        .param("endDate", "2026-01-15")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1));
    }

    @Test
    void generateReport_endDateBoundary_included() throws Exception {
        createTestData();

        // vuln4 created at Mar 16 - should be included when endDate is Mar 16
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-03-16")
                        .param("endDate", "2026-03-16")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(1));
    }

    @Test
    void generateReport_recordsOutsideRange_excluded() throws Exception {
        createTestData();

        // Date range: Feb 1 to Feb 28 (only vuln3 and incident3 fall inside)
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-02-28")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.totalIncidents").value(1))
                .andExpect(jsonPath("$.data.openIncidents").value(1));
    }

    @Test
    void generateReport_riskScoreUsesFilteredSeverityCounts() throws Exception {
        createTestData();

        // Jan range: critical=1, high=1 => risk = 1*5 + 1*3 = 8 => score = 92
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.riskScore").value(92.0));
    }

    @Test
    void generateReport_onlyStartDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void generateReport_onlyEndDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("Both startDate and endDate must be provided together, or neither"));
    }

    @Test
    void generateReport_startDateAfterEndDate_returnsValidationError() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-02-01")
                        .param("endDate", "2026-01-01")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"))
                .andExpect(jsonPath("$.message").value("startDate must not be after endDate"));
    }

    @Test
    void generateReport_invalidDateFormat_returnsBadRequest() throws Exception {
        createTestData();

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "not-a-date")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Bad Request"));
    }

    @Test
    void generateReport_jsonPdfCsvUseConsistentFilteredData() throws Exception {
        createTestData();

        // JSON report with date range
        var jsonResult = mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalVulnerabilities").value(2))
                .andExpect(jsonPath("$.data.criticalVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.highVulnerabilities").value(1))
                .andExpect(jsonPath("$.data.mediumVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.lowVulnerabilities").value(0))
                .andExpect(jsonPath("$.data.totalIncidents").value(2))
                .andExpect(jsonPath("$.data.openIncidents").value(1))
                .andExpect(jsonPath("$.data.resolvedIncidents").value(1))
                .andExpect(jsonPath("$.data.riskScore").value(92.0))
                .andReturn();

        // CSV export must reflect the same filtered data
        String csv = new String(
                mockMvc.perform(get("/api/v1/reports/project/{projectId}/csv", projectA.getId())
                                .header("Authorization", "Bearer " + tokenUserA)
                                .param("startDate", "2026-01-01")
                                .param("endDate", "2026-01-31"))
                        .andExpect(status().isOk())
                        .andReturn().getResponse().getContentAsByteArray(),
                StandardCharsets.UTF_8
        );
        org.junit.jupiter.api.Assertions.assertTrue(
                csv.contains("Critical Vulnerabilities,1\n")
                        && csv.contains("High Vulnerabilities,1\n")
                        && csv.contains("Medium Vulnerabilities,0\n")
                        && csv.contains("Low Vulnerabilities,0\n")
                        && csv.contains("Open Incidents,1\n")
                        && csv.contains("Resolved Incidents,1")
                        && csv.contains("Risk Score,92.0\n")
        );

        // PDF export must succeed and carry the same filtered data
        byte[] pdf = mockMvc.perform(get("/api/v1/reports/project/{projectId}/pdf", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31"))
                .andExpect(status().isOk())
                .andExpect(result -> org.junit.jupiter.api.Assertions.assertEquals(
                        MediaType.APPLICATION_PDF_VALUE,
                        result.getResponse().getContentType()
                ))
                .andReturn().getResponse().getContentAsByteArray();
        org.junit.jupiter.api.Assertions.assertTrue(new String(pdf, StandardCharsets.UTF_8).startsWith("%PDF-"));
        com.itextpdf.text.pdf.PdfReader reader = new com.itextpdf.text.pdf.PdfReader(pdf);
        try {
            String pdfText = com.itextpdf.text.pdf.parser.PdfTextExtractor.getTextFromPage(reader, 1);
            org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Project: Project A"));
            org.junit.jupiter.api.Assertions.assertTrue(pdfText.contains("Risk Score: 92.0"));
        } finally {
            reader.close();
        }
    }

    @Test
    void generateReport_crossProjectAccessDenied() throws Exception {
        createTestData();

        // User A is only a member of Project A; requesting Project B's report must be denied
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectB.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Forbidden"))
                .andExpect(jsonPath("$.message").value("You do not have access to this project's reports"));
    }

    @Test
    void generateReport_roleRestrictionsIntact() throws Exception {
        createTestData();

        // DEVELOPER role is not authorized for report endpoints
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenDev)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/reports/project/{projectId}/pdf", projectA.getId())
                        .header("Authorization", "Bearer " + tokenDev))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/reports/project/{projectId}/csv", projectA.getId())
                        .header("Authorization", "Bearer " + tokenDev))
                .andExpect(status().isForbidden());
    }

    // ===== MTTR Tests =====

    @Test
    void generateReport_mttr_withFractionalSeconds_preservesPrecision() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln MTTR")
                .description("Test MTTR")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusHours(1).plusMinutes(30)) // 1.5 hours
                .build();
        vulnerabilityRepository.save(vuln);

        Incident incident = Incident.builder()
                .title("Incident MTTR")
                .description("Test MTTR")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln)
                .createdAt(base)
                .resolvedAt(base.plusHours(2).plusMinutes(15)) // 2.25 hours
                .build();
        incidentRepository.save(incident);

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(1.50))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(2.25));
    }

    @Test
    void generateReport_mttr_withClosedStatusRetainsResolvedAt_includedInMttr() throws Exception {
        // CLOSED status with retained resolvedAt should be included in MTTR
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln Closed")
                .description("Closed but resolvedAt retained")
                .severity(Severity.MEDIUM)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusHours(3)) // 3 hours
                .build();
        vulnerabilityRepository.save(vuln);

        Incident incident = Incident.builder()
                .title("Incident Closed")
                .description("Closed but resolvedAt retained")
                .severity(IncidentSeverity.P3_MEDIUM)
                .status(IncidentStatus.CLOSED) // CLOSED status
                .vulnerability(vuln)
                .createdAt(base)
                .resolvedAt(base.plusHours(4)) // 4 hours - retained after CLOSED
                .build();
        incidentRepository.save(incident);

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(3.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(4.00));
    }

    @Test
    void generateReport_mttr_withReopenedClearedResolvedAt_excludedFromMttr() throws Exception {
        // Reopened records with resolvedAt cleared should be excluded
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln1 = Vulnerability.builder()
                .title("Vuln Reopened")
                .description("Reopened - resolvedAt cleared")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN) // Reopened to OPEN
                .project(projectA)
                .createdAt(base)
                .resolvedAt(null) // Cleared on reopen
                .build();
        vulnerabilityRepository.save(vuln1);

        // Another vulnerability with valid resolvedAt for comparison
        Vulnerability vuln2 = Vulnerability.builder()
                .title("Vuln Resolved")
                .description("Properly resolved")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(base.plusHours(2)) // 2 hours
                .build();
        vulnerabilityRepository.save(vuln2);

        Incident incident1 = Incident.builder()
                .title("Incident Reopened")
                .description("Reopened - resolvedAt cleared")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN) // Reopened to OPEN
                .vulnerability(vuln1)
                .createdAt(base)
                .resolvedAt(null) // Cleared on reopen
                .build();
        incidentRepository.save(incident1);

        Incident incident2 = Incident.builder()
                .title("Incident Resolved")
                .description("Properly resolved")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vuln2)
                .createdAt(base)
                .resolvedAt(base.plusHours(3)) // 3 hours
                .build();
        incidentRepository.save(incident2);

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                // Only vuln2 and incident2 should count (1 record each)
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(2.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(3.00));
    }

    @Test
    void generateReport_mttr_withZeroQualifyingRecords_returnsZero() throws Exception {
        // Only OPEN records with no resolvedAt
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        Vulnerability vuln = Vulnerability.builder()
                .title("Vuln Open")
                .description("Never resolved")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.OPEN)
                .project(projectA)
                .createdAt(base)
                .resolvedAt(null)
                .build();
        vulnerabilityRepository.save(vuln);

        Incident incident = Incident.builder()
                .title("Incident Open")
                .description("Never resolved")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.OPEN)
                .vulnerability(vuln)
                .createdAt(base)
                .resolvedAt(null)
                .build();
        incidentRepository.save(incident);

        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(0.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(0.00));
    }

    @Test
    void generateReport_mttr_withDateRange_filtersByCreatedAt() throws Exception {
        LocalDateTime base = LocalDateTime.of(2026, 1, 15, 10, 0, 0);

        // Vulnerability created in Jan, resolved in Feb
        Vulnerability vulnJan = Vulnerability.builder()
                .title("Vuln Jan")
                .description("Created in Jan")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base) // Jan 15
                .resolvedAt(base.plusDays(20)) // Feb 4
                .build();
        vulnerabilityRepository.save(vulnJan);

        // Vulnerability created in Feb, resolved in Mar
        Vulnerability vulnFeb = Vulnerability.builder()
                .title("Vuln Feb")
                .description("Created in Feb")
                .severity(Severity.HIGH)
                .status(VulnerabilityStatus.RESOLVED)
                .project(projectA)
                .createdAt(base.plusDays(30)) // Feb 14
                .resolvedAt(base.plusDays(50)) // Mar 6
                .build();
        vulnerabilityRepository.save(vulnFeb);

        // Incident created in Jan
        Incident incidentJan = Incident.builder()
                .title("Incident Jan")
                .description("Created in Jan")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vulnJan)
                .createdAt(base.plusDays(2)) // Jan 17
                .resolvedAt(base.plusDays(5)) // Jan 20
                .build();
        incidentRepository.save(incidentJan);

        // Incident created in Feb
        Incident incidentFeb = Incident.builder()
                .title("Incident Feb")
                .description("Created in Feb")
                .severity(IncidentSeverity.P2_HIGH)
                .status(IncidentStatus.RESOLVED)
                .vulnerability(vulnFeb)
                .createdAt(base.plusDays(32)) // Feb 16
                .resolvedAt(base.plusDays(35)) // Feb 19
                .build();
        incidentRepository.save(incidentFeb);

        // Query with date range Jan 1 - Jan 31 (should only include Jan records)
        mockMvc.perform(get("/api/v1/reports/project/{projectId}", projectA.getId())
                        .header("Authorization", "Bearer " + tokenUserA)
                        .param("startDate", "2026-01-01")
                        .param("endDate", "2026-01-31")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                // Only Jan records: vulnJan (20 days = 480 hours), incidentJan (3 days = 72 hours)
                .andExpect(jsonPath("$.data.vulnerabilityMttrHours").value(480.00))
                .andExpect(jsonPath("$.data.incidentMttrHours").value(72.00));
    }
}
