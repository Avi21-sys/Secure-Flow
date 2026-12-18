package com.secureflow.secureflow_backend.notification.controller;

import com.secureflow.secureflow_backend.common.dto.PagedResponse;
import com.secureflow.secureflow_backend.common.response.ApiResponse;
import com.secureflow.secureflow_backend.notification.dto.NotificationResponse;
import com.secureflow.secureflow_backend.notification.service.NotificationService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/notifications")
@RequiredArgsConstructor
public class NotificationController {

    private final NotificationService notificationService;

    // ==================== USER-FACING ENDPOINTS (CURRENT USER ONLY) ====================

    @GetMapping
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST','MANAGER','DEVELOPER')")
    public ResponseEntity<ApiResponse<PagedResponse<NotificationResponse>>> getMyNotifications(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            @RequestParam(defaultValue = "createdAt") String sortBy,
            @RequestParam(defaultValue = "desc") String sortDir
    ) {
        PagedResponse<NotificationResponse> response = notificationService.getMyNotifications(page, size, sortBy, sortDir);
        return ResponseEntity.ok(ApiResponse.<PagedResponse<NotificationResponse>>builder()
                .success(true)
                .message("Notifications fetched successfully")
                .data(response)
                .build());
    }

    @GetMapping("/unread-count")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST','MANAGER','DEVELOPER')")
    public ResponseEntity<ApiResponse<Long>> getMyUnreadCount() {
        long count = notificationService.getMyUnreadCount();
        return ResponseEntity.ok(ApiResponse.<Long>builder()
                .success(true)
                .message("Unread count fetched successfully")
                .data(count)
                .build());
    }

    @PatchMapping("/{id}/read")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST','MANAGER','DEVELOPER')")
    public ResponseEntity<ApiResponse<Void>> markAsRead(@PathVariable Long id) {
        notificationService.markAsRead(id);
        return ResponseEntity.ok(ApiResponse.<Void>builder()
                .success(true)
                .message("Notification marked as read")
                .data(null)
                .build());
    }

    @PatchMapping("/read-all")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST','MANAGER','DEVELOPER')")
    public ResponseEntity<ApiResponse<Void>> markAllAsRead() {
        notificationService.markAllAsRead();
        return ResponseEntity.ok(ApiResponse.<Void>builder()
                .success(true)
                .message("All notifications marked as read")
                .data(null)
                .build());
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST','MANAGER','DEVELOPER')")
    public ResponseEntity<ApiResponse<Void>> deleteNotification(@PathVariable Long id) {
        notificationService.deleteNotification(id);
        return ResponseEntity.ok(ApiResponse.<Void>builder()
                .success(true)
                .message("Notification deleted successfully")
                .data(null)
                .build());
    }
}