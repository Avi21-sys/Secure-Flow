package com.secureflow.secureflow_backend.auth.service;

import com.secureflow.secureflow_backend.auth.dto.AuthResponse;
import java.time.LocalDateTime;

public record LoginResult(
        AuthResponse authResponse,
        String refreshToken,
        LocalDateTime refreshTokenExpiresAt
) {
}
