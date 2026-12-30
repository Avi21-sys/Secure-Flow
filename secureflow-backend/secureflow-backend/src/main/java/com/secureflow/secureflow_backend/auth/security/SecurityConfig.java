package com.secureflow.secureflow_backend.auth.security;

import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

import java.time.LocalDateTime;

@Configuration
@RequiredArgsConstructor
@EnableMethodSecurity
@EnableWebSecurity
public class SecurityConfig {

    private final CustomUserDetailsService customUserDetailsService;

    private final JwtAuthenticationFilter jwtAuthenticationFilter;


    /*
       Main Security Configuration
    */
    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http
    ) throws Exception {


        http
                .csrf(csrf -> csrf
                        .csrfTokenRepository(
                                CookieCsrfTokenRepository.withHttpOnlyFalse()
                        )
                        .csrfTokenRequestHandler(
                                new CsrfTokenRequestAttributeHandler()
                        )
                        .ignoringRequestMatchers(
                                // Stateless JWT Bearer API endpoints — no cookie-based auth,
                                // CSRF protection not applicable and causes 403 failures.
                                "/api/v1/organizations/**",
                                "/api/v1/projects/**",
                                "/api/v1/incidents/**",
                                "/api/v1/dashboard/**",
                                "/api/v1/audits/**",
                                "/api/v1/reports/**",
                                "/api/v1/notifications/**",
                                "/api/v1/vulnerability/**"
                        )
                )


                // No session storage, JWT is stateless
                .sessionManagement(session ->
                        session.sessionCreationPolicy(
                                SessionCreationPolicy.STATELESS
                        )
                )


                // API authorization rules
                .authorizeHttpRequests(auth -> auth

                        // Public endpoints
                        .requestMatchers(
                                "/api/v1/auth/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/v3/api-docs/**"
                        )
                        .permitAll()

                        // Organization and Project endpoints require authentication
                        .requestMatchers("/api/v1/organizations/**").authenticated()
                        .requestMatchers("/api/v1/projects/**").authenticated()


// Vulnerability Comment APIs - specific rules first

                                .requestMatchers(
                                        HttpMethod.POST,
                                        "/api/v1/vulnerability/*/comments"
                                )
                                .hasAnyRole("ADMIN", "ANALYST", "DEVELOPER", "MANAGER")

                                .requestMatchers(
                                        HttpMethod.PUT,
                                        "/api/v1/vulnerability/comments/**"
                                )
                                .hasAnyRole("ADMIN", "ANALYST", "DEVELOPER", "MANAGER")

                                .requestMatchers(
                                        HttpMethod.DELETE,
                                        "/api/v1/vulnerability/comments/**"
                                )
                                .hasAnyRole("ADMIN", "ANALYST", "DEVELOPER", "MANAGER")

                                .requestMatchers(
                                        HttpMethod.GET,
                                        "/api/v1/vulnerability/*/comments"
                                )
                                .hasAnyRole("ADMIN", "ANALYST", "DEVELOPER", "MANAGER")

// General Vulnerability APIs

                                .requestMatchers(HttpMethod.POST,
                                        "/api/v1/vulnerability/**")
                                .hasAnyRole("ADMIN", "ANALYST")

                                .requestMatchers(HttpMethod.PUT,
                                        "/api/v1/vulnerability/**")
                                .hasAnyRole("ADMIN", "ANALYST")

                                .requestMatchers(HttpMethod.PATCH,
                                        "/api/v1/vulnerability/**")
                                .hasAnyRole("ADMIN", "ANALYST")

                                .requestMatchers(HttpMethod.DELETE,
                                        "/api/v1/vulnerability/**")
                                .hasRole("ADMIN")

                                .requestMatchers(HttpMethod.GET,
                                        "/api/v1/vulnerability/**")
                                .hasAnyRole(
                                        "ADMIN",
                                        "ANALYST",
                                        "DEVELOPER",
                                        "MANAGER"
                                )

                                //Incident APIs

                        // Incident APIs
                        .requestMatchers(HttpMethod.POST,
                                "/api/v1/incidents/**")
                        .hasAnyRole("ADMIN", "ANALYST")

                        .requestMatchers(HttpMethod.PUT,
                                "/api/v1/incidents/**")
                        .hasAnyRole("ADMIN", "ANALYST")

                        .requestMatchers(HttpMethod.DELETE,
                                "/api/v1/incidents/**")
                        .hasRole("ADMIN")

                        .requestMatchers(HttpMethod.GET,
                                "/api/v1/incidents/**")
                        .hasAnyRole(
                                "ADMIN",
                                "ANALYST",
                                "DEVELOPER",
                                "MANAGER"
                        )


                        .requestMatchers("/api/v1/dashboard/**")
                        .hasAnyRole("ADMIN","ANALYST","MANAGER")

                        .requestMatchers("/api/v1/audits/**")
                        .hasAnyRole("ADMIN","ANALYST","MANAGER")

                        .requestMatchers("/api/v1/reports/**")
                        .hasAnyRole("ADMIN","ANALYST","MANAGER")

                        .requestMatchers("/api/v1/notifications/**")
                        .hasAnyRole(
                                "ADMIN",
                                "ANALYST",
                                "MANAGER",
                                "DEVELOPER"
                        )

                        // Everything else requires JWT
                        .anyRequest()
                        .authenticated()
                )


                // Return JSON errors for security failures
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint((request, response, authException) -> {
                            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                            response.getWriter().write("""
                                    {"timestamp":"%s","status":401,"error":"Unauthorized","message":"Authentication required","validationErrors":null}
                                    """.formatted(LocalDateTime.now()));
                        })
                        .accessDeniedHandler((request, response, accessDeniedException) -> {
                            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                            response.getWriter().write("""
                                    {"timestamp":"%s","status":403,"error":"Forbidden","message":"Access denied","validationErrors":null}
                                    """.formatted(LocalDateTime.now()));
                        })
                )


                // Add JWT filter before Spring Security filter
                .addFilterBefore(
                        jwtAuthenticationFilter,
                        UsernamePasswordAuthenticationFilter.class
                );


        return http.build();
    }



    /*
       Authentication Provider
    */
    @Bean
    public AuthenticationProvider authenticationProvider(){


        DaoAuthenticationProvider provider =
                new DaoAuthenticationProvider(
                        customUserDetailsService
                );

        provider.setPasswordEncoder(passwordEncoder());

        return provider;
    }



    /*
       Authentication Manager
    */
    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration configuration
    ) throws Exception {

        return configuration.getAuthenticationManager();

    }



    /*
       BCrypt Password Encryption
    */
    @Bean
    public PasswordEncoder passwordEncoder(){

        return new BCryptPasswordEncoder();

    }

}
