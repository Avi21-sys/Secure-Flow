package com.secureflow.secureflow_backend.notification.service;

import com.secureflow.secureflow_backend.common.dto.PagedResponse;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.common.util.PaginationUtils;
import com.secureflow.secureflow_backend.notification.dto.NotificationResponse;
import com.secureflow.secureflow_backend.notification.entity.Notification;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.repository.NotificationRepository;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@RequiredArgsConstructor
public class NotificationServiceImpl implements NotificationService {

    private final NotificationRepository notificationRepository;

    private final UserRepository userRepository;

    // ==================== INTERNAL CREATION METHODS ====================

    @Override
    @Transactional
    public void createNotification(
            Long userId,
            String message,
            NotificationType type
    ) {
        createNotification(userId, message, type, null, null);
    }

    @Override
    @Transactional
    public void createNotification(
            Long userId,
            String message,
            NotificationType type,
            Long relatedEntityId,
            String relatedEntityType
    ) {
        User user = userRepository.findById(userId)
                .orElseThrow(() ->
                        new ResourceNotFoundException("User not found with id: " + userId)
                );

        Notification notification = Notification.builder()
                .user(user)
                .message(message)
                .type(type)
                .read(false)
                .relatedEntityId(relatedEntityId)
                .relatedEntityType(relatedEntityType)
                .build();

        notificationRepository.save(notification);
    }

    // ==================== USER-FACING QUERY METHODS ====================

    @Override
    @Transactional(readOnly = true)
    public PagedResponse<NotificationResponse> getMyNotifications(
            int page,
            int size,
            String sortBy,
            String sortDir
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        int validPage = PaginationUtils.validatePage(page);
        int validSize = PaginationUtils.validateSize(size);

        String validSortBy = PaginationUtils.validateSortField(
                sortBy,
                getAllowedSortFields(),
                "createdAt"
        );

        Sort.Direction direction = PaginationUtils.validateSortDirection(sortDir);

        Pageable pageable = PageRequest.of(validPage, validSize, Sort.by(direction, validSortBy));

        Page<Notification> notificationPage = notificationRepository
                .findByUserIdOrderByCreatedAtDesc(currentUserId, pageable);

        List<NotificationResponse> content = notificationPage.getContent()
                .stream()
                .map(this::mapToResponse)
                .toList();

        return PagedResponse.<NotificationResponse>builder()
                .content(content)
                .page(notificationPage.getNumber())
                .size(notificationPage.getSize())
                .totalElements(notificationPage.getTotalElements())
                .totalPages(notificationPage.getTotalPages())
                .first(notificationPage.isFirst())
                .last(notificationPage.isLast())
                .build();
    }

    @Override
    @Transactional(readOnly = true)
    public long getMyUnreadCount() {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        return notificationRepository.countByUserIdAndReadFalse(currentUserId);
    }

    // ==================== USER-FACING MUTATION METHODS (OWNERSHIP VALIDATED) ====================

    @Override
    @Transactional
    public void markAsRead(Long notificationId) {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        Notification notification = notificationRepository
                .findByIdAndUserId(notificationId, currentUserId)
                .orElseThrow(() ->
                        new ResourceNotFoundException("Notification not found")
                );

        notification.setRead(true);
        notificationRepository.save(notification);
    }

    @Override
    @Transactional
    public void markAllAsRead() {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        notificationRepository.markAllAsReadByUserId(currentUserId);
    }

    @Override
    @Transactional
    public void deleteNotification(Long notificationId) {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        Notification notification = notificationRepository
                .findByIdAndUserId(notificationId, currentUserId)
                .orElseThrow(() ->
                        new ResourceNotFoundException("Notification not found")
                );

        notificationRepository.delete(notification);
    }

    // ==================== HELPER METHODS ====================

    private List<String> getAllowedSortFields() {
        return List.of("id", "createdAt", "type", "read");
    }

    private NotificationResponse mapToResponse(Notification notification) {
        return NotificationResponse.builder()
                .id(notification.getId())
                .message(notification.getMessage())
                .type(notification.getType())
                .read(notification.isRead())
                .createdAt(notification.getCreatedAt())
                .relatedEntityId(notification.getRelatedEntityId())
                .relatedEntityType(notification.getRelatedEntityType())
                .build();
    }

    // Package-private for testing
    NotificationResponse mapToResponseForTest(Notification notification) {
        return mapToResponse(notification);
    }
}