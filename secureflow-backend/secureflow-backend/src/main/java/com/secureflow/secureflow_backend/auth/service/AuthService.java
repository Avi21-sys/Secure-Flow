package com.secureflow.secureflow_backend.auth.service;


import com.secureflow.secureflow_backend.auth.dto.LoginRequest;
import com.secureflow.secureflow_backend.auth.dto.RegisterRequest;

public interface AuthService {

    String register(RegisterRequest request);

    LoginResult login(LoginRequest request);

    LoginResult refresh(String rawRefreshToken);

    void logout(String rawRefreshToken);
}
