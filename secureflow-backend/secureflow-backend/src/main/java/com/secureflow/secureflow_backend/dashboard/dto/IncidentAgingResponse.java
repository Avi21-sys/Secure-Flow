package com.secureflow.secureflow_backend.dashboard.dto;

import lombok.*;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.LinkedHashMap;
import java.util.Map;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IncidentAgingResponse {

    private long totalUnresolvedIncidents;

    private Map<String, Long> agingBuckets = new LinkedHashMap<>();

    private Map<String, Map<String, Long>> agingBucketsBySeverity = new LinkedHashMap<>();

    private long oldestUnresolvedAgeDays;

    private double averageUnresolvedAgeDays;

    public static IncidentAgingResponse zeroResponse() {
        IncidentAgingResponse response = new IncidentAgingResponse();
        response.setTotalUnresolvedIncidents(0L);

        // Initialize all buckets to zero
        response.getAgingBuckets().put("0-7 days", 0L);
        response.getAgingBuckets().put("8-30 days", 0L);
        response.getAgingBuckets().put("31-60 days", 0L);
        response.getAgingBuckets().put("61-90 days", 0L);
        response.getAgingBuckets().put("over-90-days", 0L);

        // Initialize severity buckets
        String[] severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"};
        for (String severity : severities) {
            Map<String, Long> severityBuckets = new LinkedHashMap<>();
            severityBuckets.put("0-7 days", 0L);
            severityBuckets.put("8-30 days", 0L);
            severityBuckets.put("31-60 days", 0L);
            severityBuckets.put("61-90 days", 0L);
            severityBuckets.put("over-90-days", 0L);
            response.getAgingBucketsBySeverity().put(severity, severityBuckets);
        }

        response.setOldestUnresolvedAgeDays(0L);
        response.setAverageUnresolvedAgeDays(0.0);

        return response;
    }
}