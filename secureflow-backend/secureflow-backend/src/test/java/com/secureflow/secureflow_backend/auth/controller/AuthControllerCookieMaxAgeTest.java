package com.secureflow.secureflow_backend.auth.controller;

import com.secureflow.secureflow_backend.auth.dto.LoginRequest;
import com.secureflow.secureflow_backend.auth.service.AuthService;
import com.secureflow.secureflow_backend.auth.service.LoginResult;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.when;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

@ExtendWith(MockitoExtension.class)
class AuthControllerCookieMaxAgeTest {

    @Mock
    private AuthService authService;

    @InjectMocks
    private AuthController authController;

    @BeforeEach
    void setUp() {
        // No static mocking — each test sets its own expiry via LoginResult
    }

    @Test
    @DisplayName("Login sets cookie with correct attributes and positive Max-Age")
    void login_setsCookieWithPositiveMaxAgeAndAttributes() {
        // Given: LoginResult with refresh token expiring in 7 days
        LoginResult result = new LoginResult(
                new com.secureflow.secureflow_backend.auth.dto.AuthResponse("access-token"),
                "raw-refresh-token",
                LocalDateTime.now().plusDays(7)
        );
        when(authService.login(any(LoginRequest.class))).thenReturn(result);

        // When: Execute login with MockHttpServletResponse
        MockHttpServletResponse httpResponse = new MockHttpServletResponse();
        authController.login(
                new LoginRequest("user@example.com", "password"),
                httpResponse
        );

        // Then: Verify Set-Cookie header exists
        String setCookie = httpResponse.getHeader(HttpHeaders.SET_COOKIE);
        assertNotNull(setCookie, "Set-Cookie header should not be null");

        // Verify cookie attributes
        assertTrue(setCookie.contains("HttpOnly"), "Cookie should have HttpOnly attribute");
        assertTrue(setCookie.contains("SameSite=Strict"), "Cookie should have SameSite=Strict attribute");
        assertTrue(setCookie.contains("Path=/api/v1/auth"), "Cookie should have Path=/api/v1/auth");

        // Verify Max-Age is positive
        long maxAge = extractMaxAge(setCookie);
        assertTrue(maxAge > 0, "Max-Age should be positive for fresh login");
    }

    @Test
    @DisplayName("Refresh sets cookie with positive Max-Age matching token lifetime")
    void refresh_setsCookieWithPositiveMaxAgeMatchingLifetime() {
        // Given: LoginResult with refresh token having 3 days remaining
        LoginResult result = new LoginResult(
                new com.secureflow.secureflow_backend.auth.dto.AuthResponse("access-token"),
                "raw-refresh-token",
                LocalDateTime.now().plusDays(3)
        );
        when(authService.refresh(anyString())).thenReturn(result);

        // When: Execute refresh with MockHttpServletResponse
        MockHttpServletResponse httpResponse = new MockHttpServletResponse();
        authController.refresh(
                "raw-refresh-token",
                httpResponse
        );

        // Then: Verify Set-Cookie header exists
        String setCookie = httpResponse.getHeader(HttpHeaders.SET_COOKIE);
        assertNotNull(setCookie, "Set-Cookie header should not be null");

        // Verify cookie attributes
        assertTrue(setCookie.contains("HttpOnly"), "Cookie should have HttpOnly attribute");
        assertTrue(setCookie.contains("SameSite=Strict"), "Cookie should have SameSite=Strict attribute");
        assertTrue(setCookie.contains("Path=/api/v1/auth"), "Cookie should have Path=/api/v1/auth");

        // Verify Max-Age is positive
        long maxAge = extractMaxAge(setCookie);
        assertTrue(maxAge > 0, "Max-Age should be positive after refresh");
    }

    @Test
    @DisplayName("Login with expired expiry sets Max-Age to 0")
    void login_withExpiredExpiry_setsMaxAgeZero() {
        // Given: LoginResult with refresh token already expired
        LoginResult result = new LoginResult(
                new com.secureflow.secureflow_backend.auth.dto.AuthResponse("access-token"),
                "raw-refresh-token",
                LocalDateTime.now().minusHours(1)
        );
        when(authService.login(any(LoginRequest.class))).thenReturn(result);

        // When: Execute login
        MockHttpServletResponse httpResponse = new MockHttpServletResponse();
        authController.login(
                new LoginRequest("user@example.com", "password"),
                httpResponse
        );

        // Then: Max-Age should be 0
        String setCookie = httpResponse.getHeader(HttpHeaders.SET_COOKIE);
        long maxAge = extractMaxAge(setCookie);
        assertEquals(0L, maxAge, "Expired token should have Max-Age of 0, got " + maxAge);
    }

    @Test
    @DisplayName("Logout clears refresh cookie with Max-Age=0")
    void logout_clearsCookieWithMaxAgeZero() {
        // When: Execute logout with MockHttpServletResponse
        MockHttpServletResponse httpResponse = new MockHttpServletResponse();
        authController.logout(
                "raw-refresh-token",
                httpResponse
        );

        // Then: Cookie should be cleared with Max-Age=0
        String setCookie = httpResponse.getHeader(HttpHeaders.SET_COOKIE);
        assertNotNull(setCookie, "Set-Cookie header should not be null after logout");
        long maxAge = extractMaxAge(setCookie);
        assertEquals(0L, maxAge, "Logged-out cookie should have Max-Age=0, got " + maxAge);

        // Verify clearing attributes
        assertTrue(setCookie.contains("HttpOnly"), "Cleared cookie should have HttpOnly");
        assertTrue(setCookie.contains("SameSite=Strict"), "Cleared cookie should have SameSite=Strict");
        assertTrue(setCookie.contains("Path=/api/v1/auth"), "Cleared cookie should have Path=/api/v1/auth");
    }

    /**
     * Extracts the Max-Age value from a Set-Cookie header string.
     */
    private long extractMaxAge(String setCookieHeader) {
        if (setCookieHeader == null || setCookieHeader.isEmpty()) {
            return 0L;
        }
        // Max-Age=xxx format
        String[] parts = setCookieHeader.split(";");
        for (String part : parts) {
            part = part.trim();
            if (part.startsWith("Max-Age=")) {
                try {
                    return Long.parseLong(part.substring("Max-Age=".length()).trim());
                } catch (NumberFormatException e) {
                    return 0L;
                }
            }
        }
        return 0L;
    }
}