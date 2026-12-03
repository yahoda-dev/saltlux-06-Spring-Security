package com.bear.studyboard.common.security.handler;

import com.bear.studyboard.common.dto.ApiResponse;
import com.bear.studyboard.common.error.ErrorCode;
import com.bear.studyboard.common.error.ErrorResponseDTO;
import com.bear.studyboard.common.security.jwt.JwtAuthenticationFilter;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.awt.*;
import java.io.IOException;

// 인증이 필요한 주소에 인증 없이 왔을 경우 동작하는 클래스
// 예외가 발생했을 때 마지막 지점이다. 응답까지 담당
@Component
@RequiredArgsConstructor
public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint {
    // java 객체를 json 변환하기 위한 jackson 클래스
    private final ObjectMapper objectMapper;

    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException authException
    ) throws IOException, ServletException {
        Object jwtError = request.getAttribute(JwtAuthenticationFilter.JWT_ERROR_ATTRIBUTE);
        // jwtError에 담긴 값이 ErrorCode이면 code 변수에 저장하고, 아니면 UNAUTHORIZED를 기본값으로 저장해라.
        ErrorCode errorCode = jwtError instanceof ErrorCode code ? code : ErrorCode.UNAUTHORIZED;

        String detail = switch (errorCode) {
            case EXPIRED_TOKEN -> "토큰이 만료되었습니다.";
            case INVALID_TOKEN -> "토큰이 위조되었거나 형식이 잘못되었습니다.";
            default -> "Authorization: Bearer {accessToken} 헤더를 보내주세요";
        };

        ApiResponse<ErrorResponseDTO> body = ApiResponse.of(
                errorCode.getHttpStatus(),
                errorCode.getMessage(),
                ErrorResponseDTO.of(
                        errorCode,
                        detail
                )
        );

        response.setStatus(errorCode.getHttpStatus().value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        // 바로 넣진 못 하고, 자바 객체를 JSON으로 변환해야 함. (Jackson 클래스 이용)
        response.getWriter().write(objectMapper.writeValueAsString(body));
    }
}
