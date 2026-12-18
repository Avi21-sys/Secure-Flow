package com.secureflow.secureflow_backend.notification;

import com.secureflow.secureflow_backend.notification.entity.Notification;
import com.secureflow.secureflow_backend.notification.repository.NotificationRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.lang.reflect.Proxy;

@Configuration
public class RollbackTestConfig {

    @PersistenceContext
    private EntityManager entityManager;

    @Bean
    public BeanPostProcessor notificationRepositoryPostProcessor() {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
                if ("notificationRepository".equals(beanName) && bean instanceof NotificationRepository) {
                    NotificationRepository realRepo = (NotificationRepository) bean;
                    return (NotificationRepository) Proxy.newProxyInstance(
                            NotificationRepository.class.getClassLoader(),
                            new Class<?>[]{NotificationRepository.class},
                            (proxy, method, args) -> {
                                if ("save".equals(method.getName()) && args.length > 0 && args[0] instanceof Notification n) {
                                    if (isRollbackTestCase(n)) {
                                        // Execute native INSERT with invalid user_id to cause real FK violation
                                        // This happens AFTER the membership has been saved in the same transaction
                                        entityManager.createNativeQuery(
                                                "INSERT INTO notifications (user_id, message, type, is_read, related_entity_id, related_entity_type, created_at) " +
                                                "VALUES (999999, :msg, :type, :read, :relId, :relType, CURRENT_TIMESTAMP)"
                                        )
                                        .setParameter("msg", n.getMessage())
                                        .setParameter("type", n.getType().name())
                                        .setParameter("read", n.isRead())
                                        .setParameter("relId", n.getRelatedEntityId())
                                        .setParameter("relType", n.getRelatedEntityType())
                                        .executeUpdate();
                                        return n; // Unreachable due to exception
                                    }
                                }
                                return method.invoke(realRepo, args);
                            }
                    );
                }
                return bean;
            }
        };
    }

    private boolean isRollbackTestCase(Notification n) {
        return n.getUser() != null
                && n.getUser().getEmail() != null
                && n.getUser().getEmail().contains("rollback-force");
    }
}
