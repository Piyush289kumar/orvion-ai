package com.orvionai.engine.auth.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.orvionai.engine.auth.dto.AuthResponse;
import com.orvionai.engine.auth.dto.LoginRequest;
import com.orvionai.engine.auth.dto.RefreshRequest;
import com.orvionai.engine.auth.dto.RegisterRequest;
import com.orvionai.engine.auth.service.AuthService;
import com.orvionai.engine.dto.ApiResponse;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

	private final AuthService authService;

	@PostMapping("/register")
	public ResponseEntity<ApiResponse<AuthResponse>> register(@Valid @RequestBody RegisterRequest request) {

		return ResponseEntity.status(HttpStatus.CREATED)
				.body(ApiResponse.success("Registration successful", authService.register(request)));
	}

	@PostMapping("/login")
	public ResponseEntity<ApiResponse<AuthResponse>> login(@Valid @RequestBody LoginRequest request) {

		return ResponseEntity.ok(ApiResponse.success("Login successful", authService.login(request)));
	}

	@PostMapping("/refresh")
	public ResponseEntity<ApiResponse<AuthResponse>> refresh(@Valid @RequestBody RefreshRequest request) {

		return ResponseEntity
				.ok(ApiResponse.success("Token refreshed successfully", authService.refresh(request.refreshToken())));
	}

	@PostMapping("/logout")
	public ResponseEntity<ApiResponse<Void>> logout(@Valid @RequestBody RefreshRequest request) {

		authService.logout(request.refreshToken());

		return ResponseEntity.ok(ApiResponse.success("Logout successful", null));
	}

	@GetMapping("/me")
	public ResponseEntity<ApiResponse<String>> me(Authentication authentication) {

		return ResponseEntity.ok(ApiResponse.success("Authenticated successfully", authentication.getName()));
	}
}