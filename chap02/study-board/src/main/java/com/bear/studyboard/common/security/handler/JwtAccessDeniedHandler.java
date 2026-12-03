package com.bear.studyboard.common.security.handler;


import com.bear.studyboard.common.dto.ApiResponse;
import com.bear.studyboard.common.error.ErrorCode;
import com.bear.studyboard.common.error.ErrorResponseDTO;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;

// 로그인은 성공했지만, 권한이 부족한 경우 처리할 핸들러
// 403 에러를 반환함.
@Component
@RequiredArgsConstructor
public class JwtAccessDeniedHandler implements AccessDeniedHandler {
    // 자바 객체를 Json으로 변환해주는 jackson 클래스
    private final ObjectMapper objectMapper;

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException accessDeniedException
    ) throws IOException, ServletException {
        ErrorCode errorCode = ErrorCode.FORBIDDEN;

        ApiResponse<ErrorResponseDTO> body = ApiResponse.of(
                errorCode.getHttpStatus(),
                errorCode.getMessage(),
                ErrorResponseDTO.of(
                        errorCode,
                        "이 API를 호출할 권한이 없습니다."
                )
        );

        response.setStatus(errorCode.getHttpStatus().value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        // 바로 넣진 못 하고, 자바 객체를 JSON으로 변환해야 함. (Jackson 클래스 이용)
        response.getWriter().write(objectMapper.writeValueAsString(body));
    }
}
