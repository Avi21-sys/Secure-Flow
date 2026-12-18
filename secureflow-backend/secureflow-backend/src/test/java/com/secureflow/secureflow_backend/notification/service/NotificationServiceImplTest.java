package com.secureflow.secureflow_backend.notification.service;

import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.notification.dto.NotificationResponse;
import com.secureflow.secureflow_backend.notification.entity.Notification;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.repository.NotificationRepository;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class NotificationServiceImplTest {

    @Mock
    private NotificationRepository notificationRepository;

    @Mock
    private UserRepository userRepository;

    @InjectMocks
    private NotificationServiceImpl notificationService;

    private User testUser;

    @BeforeEach
    void setUp() {
        testUser = User.builder()
                .id(1L)
                .name("Test User")
                .email("test@test.com")
                .password("password")
                .role(Role.DEVELOPER)
                .enabled(true)
                .build();
    }

    // ==================== createNotification Tests ====================

    @Test
    void createNotification_withValidUser_createsNotification() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(testUser));
        when(notificationRepository.save(any(Notification.class))).thenAnswer(inv -> inv.getArgument(0));

        notificationService.createNotification(1L, "Test message", NotificationType.VULNERABILITY_ASSIGNED);

        verify(notificationRepository).save(any(Notification.class));
    }

    @Test
    void createNotification_withRelatedEntity_storesReference() {
        when(userRepository.findById(1L)).thenReturn(Optional.of(testUser));
        when(notificationRepository.save(any(Notification.class))).thenAnswer(inv -> inv.getArgument(0));

        notificationService.createNotification(1L, "Test message", NotificationType.COMMENT_ADDED, 500L, "COMMENT");

        verify(notificationRepository).save(argThat(n ->
                n.getRelatedEntityId() != null &&
                n.getRelatedEntityId().equals(500L) &&
                "COMMENT".equals(n.getRelatedEntityType())
        ));
    }

    @Test
    void createNotification_withInvalidUser_throwsException() {
        when(userRepository.findById(999L)).thenReturn(Optional.empty());

        assertThatThrownBy(() ->
                notificationService.createNotification(999L, "Test", NotificationType.SYSTEM)
        ).isInstanceOf(ResourceNotFoundException.class)
         .hasMessageContaining("User not found with id: 999");
    }

    // ==================== mapToResponse Tests ====================

    @Test
    void mapToResponse_includesAllFields() {
        Notification notification = Notification.builder()
                .id(10L)
                .user(testUser)
                .message("Test notification")
                .type(NotificationType.VULNERABILITY_ASSIGNED)
                .read(false)
                .createdAt(LocalDateTime.now().minusHours(1))
                .relatedEntityId(100L)
                .relatedEntityType("VULNERABILITY")
                .build();

        NotificationResponse response = notificationService.mapToResponseForTest(notification);

        assertThat(response.getId()).isEqualTo(10L);
        assertThat(response.getMessage()).isEqualTo("Test notification");
        assertThat(response.getType()).isEqualTo(NotificationType.VULNERABILITY_ASSIGNED);
        assertThat(response.isRead()).isFalse();
        assertThat(response.getCreatedAt()).isEqualTo(notification.getCreatedAt());
        assertThat(response.getRelatedEntityId()).isEqualTo(100L);
        assertThat(response.getRelatedEntityType()).isEqualTo("VULNERABILITY");
    }

    @Test
    void mapToResponse_withoutRelatedEntity_hasNullFields() {
        Notification notification = Notification.builder()
                .id(30L)
                .user(testUser)
                .message("No reference")
                .type(NotificationType.SYSTEM)
                .read(false)
                .createdAt(LocalDateTime.now())
                .build();

        NotificationResponse response = notificationService.mapToResponseForTest(notification);

        assertThat(response.getRelatedEntityId()).isNull();
        assertThat(response.getRelatedEntityType()).isNull();
    }
}