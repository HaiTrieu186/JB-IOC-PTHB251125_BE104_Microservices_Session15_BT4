package re.edu.identityservice.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import re.edu.identityservice.dto.request.RefreshTokenRequest;
import re.edu.identityservice.dto.request.UserLoginRequest;
import re.edu.identityservice.dto.response.TokenResponse;
import re.edu.identityservice.service.UserService;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {
    private final UserService userService;

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@RequestBody UserLoginRequest request) {
        return ResponseEntity.ok(userService.login(request));
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refreshToken(@RequestBody RefreshTokenRequest request) {
        try {
            TokenResponse response = userService.refreshToken(request);
            return ResponseEntity.ok(response);
        } catch (RuntimeException e) {
            // Trả về 403 Forbidden theo đúng yêu cầu kiểm thử
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", e.getMessage()));
        }
    }
}