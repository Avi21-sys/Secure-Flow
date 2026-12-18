package com.secureflow.secureflow_backend.notification.service;

import com.secureflow.secureflow_backend.notification.dto.NotificationResponse;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.common.dto.PagedResponse;

import java.util.List;

public interface NotificationService {

    // Internal: create notification for a specific recipient (used by business services)
    void createNotification(
            Long userId,
            String message,
            NotificationType type
    );

    // Internal: create notification with related entity reference
    void createNotification(
            Long userId,
            String message,
            NotificationType type,
            Long relatedEntityId,
            String relatedEntityType
    );

    // User-facing: get authenticated user's paginated notifications
    PagedResponse<NotificationResponse> getMyNotifications(
            int page,
            int size,
            String sortBy,
            String sortDir
    );

    // User-facing: get authenticated user's unread count
    long getMyUnreadCount();

    // User-facing: mark a notification as read (ownership validated)
    void markAsRead(Long notificationId);

    // User-facing: mark all notifications as read for authenticated user
    void markAllAsRead();

    // User-facing: delete a notification (ownership validated)
    void deleteNotification(Long notificationId);
}
