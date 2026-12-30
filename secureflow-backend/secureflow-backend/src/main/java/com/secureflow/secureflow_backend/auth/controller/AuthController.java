package com.secureflow.secureflow_backend.auth.controller;

import com.secureflow.secureflow_backend.auth.dto.AuthResponse;
import com.secureflow.secureflow_backend.auth.dto.LoginRequest;
import com.secureflow.secureflow_backend.auth.dto.RegisterRequest;
import com.secureflow.secureflow_backend.auth.service.AuthService;
import com.secureflow.secureflow_backend.auth.service.LoginResult;
import com.secureflow.secureflow_backend.common.exception.InvalidRefreshTokenException;
import com.secureflow.secureflow_backend.common.response.ApiResponse;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.beans.factory.annotation.Value;

import com.secureflow.secureflow_backend.util.CookieExpiryCalculator;

import java.time.Duration;
import java.time.LocalDateTime;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    @Value("${jwt.refresh-expiration}")
    private long refreshExpiration;

    @Value("${jwt.refresh-max-lifetime}")
    private long refreshMaxLifetime;

    @Value("${jwt.secure-cookie}")
    private boolean secureCookie;

    private final CookieExpiryCalculator cookieExpiryCalculator = new CookieExpiryCalculator();

    @PostMapping("/register")
    public ResponseEntity<ApiResponse<String>> register(
            @Valid @RequestBody RegisterRequest request
    ){
        String message = authService.register(request);
        ApiResponse<String> response = ApiResponse.<String>builder()
                .success(true)
                .message(message)
                .data(null)
                .build();
        return ResponseEntity.ok(response);
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse<AuthResponse>> login(
            @RequestBody LoginRequest request,
            HttpServletResponse httpResponse
    ) {

        LoginResult result = authService.login(request);

        // Calculate cookie Max-Age using the CookieExpiryCalculator.
        // This ensures the cookie cannot outlive the server-side refresh token
        // and respects both the configured refresh-expiration and absolute session maximum.
        long maxAgeMs = cookieExpiryCalculator.calculateMaxAgeForLogin(
                result.refreshTokenExpiresAt(),
                LocalDateTime.now()
        );

        // Create refresh token cookie with dynamic Max-Age.
        ResponseCookie refreshCookie = ResponseCookie.from(
                        "refreshToken",
                        result.refreshToken()
                )
                .httpOnly(true)
                .secure(secureCookie)
                .path("/api/v1/auth")
                .maxAge(Duration.ofMillis(maxAgeMs))
                .sameSite("Strict")
                .build();

        httpResponse.addHeader(
                HttpHeaders.SET_COOKIE,
                refreshCookie.toString()
        );

        ApiResponse<AuthResponse> response = ApiResponse.<AuthResponse>builder()
                .success(true)
                .message("Login successful")
                .data(result.authResponse())
                .build();

        return ResponseEntity.ok(response);
    }

    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<AuthResponse>> refresh(
            @CookieValue(
                    name = "refreshToken",
                    required = false
            ) String rawRefreshToken,
            HttpServletResponse httpResponse
    ) {

        // 1. Check whether the refresh cookie exists.
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new InvalidRefreshTokenException(
                    "Refresh token is missing"
            );
        }

        // 2. Validate and rotate the refresh token.
        LoginResult result = authService.refresh(rawRefreshToken);

        // 3. Create a replacement refresh-token cookie with dynamic Max-Age.
        // Use the CookieExpiryCalculator with the actual refresh token expiry
        // returned from the service, so the cookie cannot outlive the server-side session.
        long maxAgeMs = cookieExpiryCalculator.calculateMaxAgeForRefresh(
                result.refreshTokenExpiresAt(),
                LocalDateTime.now()
        );

        ResponseCookie refreshCookie = ResponseCookie.from(
                        "refreshToken",
                        result.refreshToken()
                )
                .httpOnly(true)
                .secure(secureCookie)
                .path("/api/v1/auth")
                .maxAge(Duration.ofMillis(maxAgeMs))
                .sameSite("Strict")
                .build();

        // 4. Send the replacement cookie.
        httpResponse.addHeader(
                HttpHeaders.SET_COOKIE,
                refreshCookie.toString()
        );

        // 5. Return the new access token.
        ApiResponse<AuthResponse> response =
                ApiResponse.<AuthResponse>builder()
                        .success(true)
                        .message("Token refreshed successfully")
                        .data(result.authResponse())
                        .build();

        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<String>> logout(
            @CookieValue(
                    name = "refreshToken",
                    required = false
            ) String rawRefreshToken,
            HttpServletResponse httpResponse
    ) {

        // Revoke the refresh-token family.
        authService.logout(rawRefreshToken);

        // Clear the browser's refresh-token cookie.
        ResponseCookie clearCookie = ResponseCookie.from(
                        "refreshToken",
                        ""
                )
                .httpOnly(true)
                .secure(secureCookie)
                .path("/api/v1/auth")
                .maxAge(Duration.ZERO)
                .sameSite("Strict")
                .build();

        httpResponse.addHeader(
                HttpHeaders.SET_COOKIE,
                clearCookie.toString()
        );

        ApiResponse<String> response = ApiResponse.<String>builder()
                .success(true)
                .message("Logout successful")
                .data(null)
                .build();

        return ResponseEntity.ok(response);
    }

    @GetMapping("/csrf")
    public ResponseEntity<ApiResponse<String>> getCsrfToken(
            CsrfToken csrfToken
    ) {

        ApiResponse<String> response = ApiResponse.<String>builder()
                .success(true)
                .message("CSRF token generated successfully")
                .data(csrfToken.getToken())
                .build();

        return ResponseEntity.ok(response);
    }
}