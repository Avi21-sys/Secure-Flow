package com.secureflow.secureflow_backend.config;

import com.secureflow.secureflow_backend.auth.security.JwtService;
import com.secureflow.secureflow_backend.auth.security.SecurityUser;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import org.springframework.stereotype.Component;

import java.util.function.Function;

@Component
public class TestJwtUtil {

    private final JwtService jwtService;

    public TestJwtUtil(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    public String generateToken(Long userId, String email, Role role, Long... orgIds) {
        User user = User.builder()
                .id(userId)
                .name("Test User " + userId)
                .email(email)
                .password("password")
                .role(role)
                .enabled(true)
                .build();
        SecurityUser securityUser = new SecurityUser(user);
        return jwtService.generateToken(securityUser);
    }

    public String generateTokenWithCustomUser(Function<User.UserBuilder, User> userBuilder) {
        User user = userBuilder.apply(User.builder());
        SecurityUser securityUser = new SecurityUser(user);
        return jwtService.generateToken(securityUser);
    }
}