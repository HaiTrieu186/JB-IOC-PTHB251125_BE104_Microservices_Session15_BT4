package re.edu.identityservice.service;

import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import re.edu.identityservice.config.CustomUserDetails;
import re.edu.identityservice.dto.request.RefreshTokenRequest;
import re.edu.identityservice.dto.request.UserLoginRequest;
import re.edu.identityservice.dto.response.TokenResponse;
import re.edu.identityservice.entity.RefreshToken;
import re.edu.identityservice.entity.User;
import re.edu.identityservice.repository.RefreshTokenRepository;
import re.edu.identityservice.util.JwtUtils;


@Service
@RequiredArgsConstructor
public class UserService {
    private final AuthenticationManager authenticationManager;
    private final JwtUtils jwtUtils;
    private final RefreshTokenService refreshTokenService;
    private final RefreshTokenRepository refreshTokenRepository;

    public TokenResponse login(UserLoginRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );
        CustomUserDetails userDetails = (CustomUserDetails) authentication.getPrincipal();
        String accessToken = jwtUtils.generateAccessToken(userDetails);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(userDetails.getUser().getId());

        return TokenResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken.getToken())
                .build();
    }

    @Transactional
    public TokenResponse refreshToken(RefreshTokenRequest request) {
        String requestToken = request.getRefreshToken();

        // 1. Tìm bản ghi Refresh Token cũ trong DB
        RefreshToken existingToken = refreshTokenService.findByToken(requestToken);

        // 2. Kiểm tra xem đã hết hạn chưa
        refreshTokenService.verifyExpiration(existingToken);

        // 3. TOKEN ROTATION: Xóa hẳn bản ghi token cũ này đi
        User user = existingToken.getUser();
        refreshTokenRepository.delete(existingToken);

        // 4. Sinh Access Token mới
        CustomUserDetails userDetails = new CustomUserDetails(user);
        String newAccessToken = jwtUtils.generateAccessToken(userDetails);

        // 5. Sinh Refresh Token mới tinh và lưu DB
        RefreshToken newRefreshToken = refreshTokenService.createRefreshToken(user.getId());

        // 6. Trả cặp token mới cho client
        return TokenResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(newRefreshToken.getToken())
                .build();
    }
}