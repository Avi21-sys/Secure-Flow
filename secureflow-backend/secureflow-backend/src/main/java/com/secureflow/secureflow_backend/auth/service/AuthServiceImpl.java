package com.secureflow.secureflow_backend.auth.service;

import com.secureflow.secureflow_backend.auth.dto.AuthResponse;
import com.secureflow.secureflow_backend.auth.dto.LoginRequest;
import com.secureflow.secureflow_backend.auth.dto.RegisterRequest;
import com.secureflow.secureflow_backend.user.entity.RefreshToken;
import com.secureflow.secureflow_backend.user.entity.Role;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.RefreshTokenRepository;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.auth.security.CustomUserDetailsService;
import com.secureflow.secureflow_backend.auth.security.JwtService;
import com.secureflow.secureflow_backend.user.service.RefreshTokenRotationResult;
import com.secureflow.secureflow_backend.user.service.RefreshTokenService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {

    private final PasswordEncoder passwordEncoder;
    private final UserRepository userRepository;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final CustomUserDetailsService customUserDetailsService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenService refreshTokenService;

    @Value("${jwt.refresh-expiration}")
    private long refreshExpiration;

    @Value("${jwt.refresh-max-lifetime}")
    private long refreshMaxLifetime;

    @Override
    public String register(RegisterRequest request) {
        // Check if the email already exists
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException("Email is already in use");
        }

        // Create a new user entity and set its properties
        User user = User.builder()
                .name(request.getName())
                .email(request.getEmail())
                // Encode the password before saving it to the database
                .password(passwordEncoder.encode(request.getPassword()))
                .role(Role.DEVELOPER) // Set the default role to DEVELOPER
                .build();

        userRepository.save(user); // Save the user to the database

        return "User registered successfully";
    }

    @Override
    public LoginResult login(LoginRequest request) {

        // 1. Authenticate user credentials.
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        // 2. Load the actual user from the database.
        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() ->
                        new IllegalArgumentException("User not found")
                );

        // 3. Load UserDetails for access-token generation.
        UserDetails userDetails =
                customUserDetailsService.loadUserByUsername(
                        request.getEmail()
                );

        // 4. Generate access JWT.
        String accessToken = jwtService.generateToken(userDetails);

        // 5. Generate raw refresh token.
        String rawRefreshToken =
                refreshTokenService.generateRefreshToken();

        // 6. Calculate hash of refresh token.
        String tokenHash =
                refreshTokenService.hashToken(rawRefreshToken);

        // 7. Calculate token expiration times.
        LocalDateTime now = LocalDateTime.now();

        LocalDateTime refreshExpiry =
                now.plus(Duration.ofMillis(refreshExpiration));

        LocalDateTime sessionExpiry =
                now.plus(Duration.ofMillis(refreshMaxLifetime));

        // 8. Create refresh token entity.
        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .tokenHash(tokenHash)
                .tokenFamily(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiresAt(refreshExpiry)
                .sessionExpiresAt(sessionExpiry)
                .build();

        // 9. Save refresh token in database.
        refreshTokenRepository.save(refreshToken);

        // 10. Prepare access-token response.
        AuthResponse authResponse = AuthResponse.builder()
                .token(accessToken)
                .build();

        // 11. Return both values internally, including the refresh token expiry.
        return new LoginResult(
                authResponse,
                rawRefreshToken,
                refreshExpiry
        );
    }

    @Override
    public LoginResult refresh(String rawRefreshToken) {

        // 1. Validate and rotate the existing refresh token.
        RefreshTokenRotationResult rotationResult =
                refreshTokenService.rotateRefreshToken(rawRefreshToken);



        // 3. Load UserDetails using the user's email.
        UserDetails userDetails =
                customUserDetailsService.loadUserByUsername(
                        rotationResult.email()
                );

        // 4. Generate a new access JWT.
        String accessToken = jwtService.generateToken(userDetails);

        // 5. Prepare the access-token response.
        AuthResponse authResponse = AuthResponse.builder()
                .token(accessToken)
                .build();

        // 6. Return the access token, new raw refresh token, and its expiry.
        return new LoginResult(
                authResponse,
                rotationResult.rawRefreshToken(),
                rotationResult.refreshTokenExpiresAt()
        );
    }

    @Override
    public void logout(String rawRefreshToken) {
        refreshTokenService.revokeByRawToken(rawRefreshToken);
    }
}
