package com.secureflow.secureflow_backend.notification.entity;

public enum NotificationType {

    VULNERABILITY_CREATED,

    CRITICAL_VULNERABILITY,

    INCIDENT_CREATED,

    INCIDENT_UPDATED,

    INCIDENT_RESOLVED,

    SYSTEM,

    // Phase 8 - New notification types
    VULNERABILITY_ASSIGNED,

    VULNERABILITY_REASSIGNED,

    VULNERABILITY_STATUS_CHANGED,

    COMMENT_ADDED,

    PROJECT_MEMBER_ADDED,

    ORGANIZATION_MEMBER_ADDED
}
