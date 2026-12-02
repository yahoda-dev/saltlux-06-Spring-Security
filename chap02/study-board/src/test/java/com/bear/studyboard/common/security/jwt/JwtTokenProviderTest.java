package com.bear.studyboard.common.security.jwt;

import com.bear.studyboard.member.entity.MemberRole;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.junit.jupiter.api.Assertions.*;

class JwtTokenProviderTest {
    private static final String SECRET = "saltlux-llm-course-fighting-2026-secret-key-must-be-over-32bytes";
    private static final long ONE_HOUR = 3600000L;
    private final JwtTokenProvider jwtTokenProvider = new JwtTokenProvider(SECRET, ONE_HOUR);

    @Test
    void createToken() {
        String token = jwtTokenProvider.createAccessToken(
                1L, "hello@hello.com", MemberRole.ADMIN
        );
        System.out.println("token = " + token);
    }

    @Test
    void validateToken() {
        String token = jwtTokenProvider.createAccessToken(
                1L, "hello@hello.com", MemberRole.ADMIN
        );
        System.out.println("token = " + token);

        Claims claims = jwtTokenProvider.parseClaims(token);

        assertThat(claims.getSubject()).isEqualTo("1");
    }

    @Test
    @DisplayName("Payload는 암호화가 아니라 인코딩이다 -> 비밀키 없이 누구든 읽을 수 있다.")
    void  payloadEncoding() {
        String token = jwtTokenProvider.createAccessToken(1L, "user@gmail.com", MemberRole.ADMIN);

        String payloadJson = decode(token.split("\\.")[1]);
        System.out.println("payloadJson = " + payloadJson);
    }

    // base64로 인코딩된 문자열을 다시 디코딩 하는 메서드
    private String decode(String base64Url) {
        return new String(Base64.getUrlDecoder().decode(base64Url), StandardCharsets.UTF_8);
    }


}