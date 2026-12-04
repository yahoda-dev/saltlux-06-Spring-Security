package com.bear.studyboard.common.security.jwt;

import com.bear.studyboard.common.error.ErrorCode;
import com.bear.studyboard.common.security.userdetails.CustomUserDetails;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;


// 이 요청을 보낸 사용자가 누구인지만 알려주는 필터
// HTTP 요청 헤더의 Authorization에서 토큰을 검증하여 인증된 사용자를 시큐리티 컨텍스트 홀더에 넣는 역할이다.
@Slf4j
public class JwtAuthenticationFilter extends OncePerRequestFilter {
    private final JwtTokenProvider jwtTokenProvider;
    // 토큰이 잘못된 걸 전달할 때 사용할 리퀘스트 객체의 속성 이름
    public static final String JWT_ERROR_ATTRIBUTE = "jwtError";
    private final long renewThreshold;

    public JwtAuthenticationFilter(
            JwtTokenProvider jwtTokenProvider,
            long renewThreshold) {
        this.jwtTokenProvider = jwtTokenProvider;
        this.renewThreshold = renewThreshold;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        // bearer를 제거하지 않은 상태의 토큰
        String bearerToken = request.getHeader(HttpHeaders.AUTHORIZATION);
        // bearer를 제거한 JWT 토큰
        String accessToken = jwtTokenProvider.resolveToken(bearerToken);

        // 토큰이 null이 아닐 경우
        if (accessToken != null) {
            try {
                CustomUserDetails userDetails = jwtTokenProvider.parseAccessToken(accessToken);

                UsernamePasswordAuthenticationToken authentication =
                        UsernamePasswordAuthenticationToken.authenticated(userDetails, null, userDetails.getAuthorities());

                // Security Context Holder에 인증 정보 넣기
                SecurityContext context = SecurityContextHolder.createEmptyContext();
                context.setAuthentication(authentication);
                SecurityContextHolder.setContext(context);

                if (isExpiredSoon(accessToken)) {
                    log.debug("isExpiredSoon Method called!!");
                    String newAccessToken = jwtTokenProvider.createAccessToken(userDetails);
                    response.setHeader(
                            HttpHeaders.AUTHORIZATION,
                            JwtTokenProvider.BEARER_PREFIX + newAccessToken);
                }

            } // 토큰에 문제가 있을 경우 리퀘스트에 Attribute를 담아서 다음 필터로 넘긴다.
            catch (ExpiredJwtException e) {
                // 만료된 토큰일 경우 EXPIRED_TOKEN 예외를 전달
                request.setAttribute(JWT_ERROR_ATTRIBUTE, ErrorCode.EXPIRED_TOKEN);
            } catch (JwtException | IllegalArgumentException e) {
                // 그 외 모든 예외의 경우 유효하지 않은 토큰 예외를 전달
                request.setAttribute(JWT_ERROR_ATTRIBUTE, ErrorCode.INVALID_TOKEN);
            }
        }
        // 로그인 시도 요청이라 토큰이 없는 경우 위 if문 수행 없이 다음 필터로 넘기기만 한다.
        filterChain.doFilter(request, response);
    }

    private boolean isExpiredSoon(String token) {
        Claims claims = jwtTokenProvider.parseClaims(token);
        long remainingTime =
                claims.getExpiration().getTime() - System.currentTimeMillis();

        return remainingTime <= renewThreshold;
    }
}