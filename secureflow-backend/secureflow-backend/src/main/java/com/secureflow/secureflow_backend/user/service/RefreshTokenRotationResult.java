package com.secureflow.secureflow_backend.user.service;

import com.secureflow.secureflow_backend.user.entity.User;
import java.time.LocalDateTime;

public record RefreshTokenRotationResult(String email, String rawRefreshToken, LocalDateTime refreshTokenExpiresAt) {
}
