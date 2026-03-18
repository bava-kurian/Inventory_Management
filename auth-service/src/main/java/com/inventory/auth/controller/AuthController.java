package com.inventory.auth.controller;

import com.inventory.auth.dto.AuthResponse;
import com.inventory.auth.dto.LoginRequest;
import com.inventory.auth.dto.RegisterRequest;
import com.inventory.auth.dto.ValidateTokenRequest;
import com.inventory.auth.security.JwtTokenProvider;
import com.inventory.auth.service.AuthService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
@Slf4j
public class AuthController {

    private final AuthService authService;
    private final JwtTokenProvider jwtTokenProvider;

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@RequestBody RegisterRequest request) {
        log.info("Register request for user: {}", request.getUsername());
        try {
            authService.registerUser(request);
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(AuthResponse.builder()
                            .message("User registered successfully")
                            .username(request.getUsername())
                            .build());
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(AuthResponse.builder()
                            .message(ex.getMessage())
                            .build());
        }
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody LoginRequest request) {
        log.info("Login request for user: {}", request.getUsername());
        try {
            String token = authService.loginUser(request);
            String refreshToken = jwtTokenProvider.generateRefreshToken(request.getUsername());
            return ResponseEntity.ok(AuthResponse.builder()
                    .token(token)
                    .refreshToken(refreshToken)
                    .username(request.getUsername())
                    .message("Login successful")
                    .build());
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(AuthResponse.builder()
                            .message(ex.getMessage())
                            .build());
        }
    }

    @PostMapping("/validate")
    public ResponseEntity<AuthResponse> validateToken(@RequestBody ValidateTokenRequest request) {
        log.info("Token validation request");
        boolean isValid = authService.validateToken(request.getToken());
        if (isValid) {
            String username = authService.getUsernameFromToken(request.getToken());
            return ResponseEntity.ok(AuthResponse.builder()
                    .username(username)
                    .message("Token is valid")
                    .build());
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(AuthResponse.builder()
                        .message("Token is invalid or expired")
                        .build());
    }

    @GetMapping("/health")
    public ResponseEntity<AuthResponse> health() {
        log.info("Health check request");
        return ResponseEntity.ok(AuthResponse.builder()
                .message("Auth service is running")
                .build());
    }
}

