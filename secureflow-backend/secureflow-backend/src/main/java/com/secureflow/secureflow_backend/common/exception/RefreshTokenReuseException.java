package com.secureflow.secureflow_backend.common.exception;

public class RefreshTokenReuseException extends InvalidRefreshTokenException {
    public RefreshTokenReuseException(String message) {
        super(message);
    }
}
