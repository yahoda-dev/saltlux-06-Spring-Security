package com.bear.studyboard.common.security.jwt;

import com.bear.studyboard.common.security.userdetails.CustomUserDetails;
import com.bear.studyboard.member.entity.MemberRole;
import com.ethlo.time.DateTime;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SecretKeyAlgorithm;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cglib.core.Local;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Date;

/*
JWT 발급 및 검증하는 클래스
*/
@Component
public class JwtTokenProvider {
    public static final String BEARER_PREFIX = "Bearer "; // 베어러 접두어
    private final long accessTokenExpiration; // 만료 기간
    private final SecretKey secretKey;        // 시크릿 키

    public JwtTokenProvider(
            @Value("${jwt.secret}") String secret,
            @Value("${jwt.access-token-expiration}") long accessTokenExpiration
    ) {
        // yaml 파일의 Base64 문자열을 꺼내와 바이트로 변환한 다음 HMAC-SHA 비밀키 객체를 쓰는 것
        // this.secretKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));
        this.secretKey = Keys.hmacShaKeyFor(
                secret.getBytes(StandardCharsets.UTF_8)
        ); // 일반 문자열로 만들 때
        this.accessTokenExpiration = accessTokenExpiration;
    }


    // 토큰 발급
    // Payload는 누구나 디코딩해서 읽을 수 있으니 민감한 값(eg., 비밀번호)을 넣으면 안 된다
    public String createAccessToken(
            Long memberId,
            String email,
            MemberRole role
    ) {
        // 만료 기한 지정
        Date now = new Date();
        // 만료일(함수 호출 시간 + 만료 기한)
        Date expiresAt = new Date(now.getTime() + accessTokenExpiration);

        return Jwts.builder()
                .header().type("JWT").and()
                // 공개 클레임 sub : 토큰의 주인
                .subject(String.valueOf(memberId))
                // 비공개 클레임(사용자 정의 넣는 곳)
                .claim("role", "ROLE_" + role.name()) // 권한
                .claim("email", email) // 이메일
                .issuedAt(now) // 생성일
                .expiration(expiresAt) // 만료일
                .signWith(secretKey)
                .compact();
    }

    public String createAccessToken(CustomUserDetails user) {
        return this.createAccessToken(
                user.getMemberId(),
                user.getEmail(),
                MemberRole.valueOf(user.getRole().replace("ROLE_", ""))
        );
    }


    // 토큰 검증 메서드
    public Claims parseClaims(String token) throws JwtException {
        return Jwts.parser()
                // 서명 확인하는 메서드
                .verifyWith(secretKey)
                .build() // 여기까지 JWT Parser를 준비하는 메서드
                .parseSignedClaims(token) // 준비한 Parser로 토큰을 검증하는 메서드
                .getPayload(); // payload에 담긴 Claim들을 모아놓은 Claims객체 반환
    }

    // 베어러 토큰 분해 메서드
    // Bearer xxx.yyyy.zzz 형식의 문자열로 authentication에 담겨서 오기 때문에 분리를 해줘야 함
    public String resolveToken(String authorizationHeader) {
        if (authorizationHeader == null ||
                !authorizationHeader.startsWith(BEARER_PREFIX)) {
            return null;
        }

        return authorizationHeader.substring(BEARER_PREFIX.length()).trim();
    }

    public long getAccessTokenExpiration() {
        return accessTokenExpiration;
    }

    // 토큰을 검증하고, Claims로 CustomUserDetails를 만들어 반환하는 메서드
    public CustomUserDetails parseAccessToken(String accessToken) throws JwtException {
        Claims claims = parseClaims(accessToken);

        return new CustomUserDetails(
                Long.valueOf(claims.getSubject()),
                claims.get("email", String.class),
                claims.get("role", String.class));
    }
}
