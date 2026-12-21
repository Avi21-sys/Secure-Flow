package com.secureflow.secureflow_backend.report.generator;

import com.itextpdf.text.pdf.PdfReader;
import com.itextpdf.text.pdf.parser.PdfTextExtractor;
import com.secureflow.secureflow_backend.report.dto.OrganizationReportResponse;
import com.secureflow.secureflow_backend.report.dto.ReportResponse;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportGeneratorTest {

    private ReportResponse filteredReport() {
        return ReportResponse.builder()
                .reportType("PROJECT_SECURITY")
                .projectName("Project A")
                .totalVulnerabilities(2)
                .criticalVulnerabilities(1)
                .highVulnerabilities(1)
                .mediumVulnerabilities(0)
                .lowVulnerabilities(0)
                .totalIncidents(2)
                .openIncidents(1)
                .resolvedIncidents(1)
                .riskScore(92.0)
                .build();
    }

    @Test
    void csvGenerator_emitsFilteredValues() {
        byte[] csv = new CsvReportGenerator().generate(filteredReport());

        String content = new String(csv, StandardCharsets.UTF_8);
        assertTrue(content.contains("Critical Vulnerabilities,1\n"));
        assertTrue(content.contains("High Vulnerabilities,1\n"));
        assertTrue(content.contains("Medium Vulnerabilities,0\n"));
        assertTrue(content.contains("Low Vulnerabilities,0\n"));
        assertTrue(content.contains("Open Incidents,1\n"));
        assertTrue(content.contains("Resolved Incidents,1"));
        assertTrue(content.contains("Risk Score,92.0\n"));
        assertTrue(content.contains("Project,Project A\n"));
    }

    @Test
    void pdfGenerator_emitsValidPdfWithFilteredValues() throws IOException {
        byte[] pdf = new PdfReportGenerator().generate(filteredReport());

        assertArrayEquals("%PDF-".getBytes(StandardCharsets.US_ASCII),
                new String(pdf, StandardCharsets.US_ASCII).substring(0, 5).getBytes(StandardCharsets.US_ASCII));

        PdfReader reader = new PdfReader(pdf);
        try {
            String content = PdfTextExtractor.getTextFromPage(reader, 1);
            assertTrue(content.contains("Project: Project A"));
            assertTrue(content.contains("Critical: 1"));
            assertTrue(content.contains("High: 1"));
            assertTrue(content.contains("Medium: 0"));
            assertTrue(content.contains("Low: 0"));
            assertTrue(content.contains("Open Incidents: 1"));
            assertTrue(content.contains("Resolved Incidents: 1"));
            assertTrue(content.contains("Risk Score: 92.0"));
        } finally {
            reader.close();
        }
    }

    @Test
    void pdfGenerator_emitsValidOrganizationPdfWithOrganizationData() throws IOException {
        OrganizationReportResponse orgReport = OrganizationReportResponse.builder()
                .reportType("ORGANIZATION_SECURITY")
                .organizationName("Org A")
                .totalProjects(2)
                .totalVulnerabilities(4)
                .criticalVulnerabilities(1)
                .highVulnerabilities(1)
                .mediumVulnerabilities(1)
                .lowVulnerabilities(1)
                .totalIncidents(4)
                .openIncidents(2)
                .resolvedIncidents(2)
                .riskScore(91.0)
                .vulnerabilityMttrHours(120.0)
                .incidentMttrHours(0.0)
                .build();

        byte[] pdf = new PdfReportGenerator().generate(orgReport);

        assertArrayEquals("%PDF-".getBytes(StandardCharsets.US_ASCII),
                new String(pdf, StandardCharsets.US_ASCII).substring(0, 5).getBytes(StandardCharsets.US_ASCII));

        PdfReader reader = new PdfReader(pdf);
        try {
            String content = PdfTextExtractor.getTextFromPage(reader, 1);
            assertTrue(content.contains("Organization: Org A"));
            assertTrue(content.contains("Total Projects: 2"));
            assertTrue(content.contains("Risk Score: 91.0"));
            assertTrue(content.contains("Critical: 1"));
            assertTrue(content.contains("High: 1"));
            assertTrue(content.contains("Medium: 1"));
            assertTrue(content.contains("Low: 1"));
            assertTrue(content.contains("Total Incidents: 4"));
            assertTrue(content.contains("Open Incidents: 2"));
            assertTrue(content.contains("Resolved Incidents: 2"));
            assertTrue(content.contains("Vulnerability MTTR Hours: 120.0"));
            assertTrue(content.contains("Incident MTTR Hours: 0.0"));
        } finally {
            reader.close();
        }
    }
}
