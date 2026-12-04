package com.bear.studyboard.common.security;

import com.bear.studyboard.common.security.handler.JwtAccessDeniedHandler;
import com.bear.studyboard.common.security.handler.JwtAuthenticationEntryPoint;
import com.bear.studyboard.common.security.jwt.JwtAuthenticationFilter;
import com.bear.studyboard.common.security.jwt.JwtTokenProvider;
import com.bear.studyboard.member.entity.MemberRole;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@RequiredArgsConstructor
public class SecurityConfig {
    private final JwtTokenProvider jwtTokenProvider;
    private final JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint;
    private final JwtAccessDeniedHandler jwtAccessDeniedHandler;

    @Bean // 변환된 SecurityFilterChian 객체를 Spring Bean으로 등록(원래 동작하던 객체를 커스텀하여 갱신한 것)
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            JwtTokenProvider jwtTokenProvider,
            @Value("${jwt.renew-threshold}") long renewThreshold) {
        http.
                csrf(AbstractHttpConfigurer::disable) // CSRF 끄기
                // 브라우저 기본 로그인 화면을 사용한다는 메서드, Basic 인증 팝업을 사용하지 않음
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                // chap2는 토큰 방식을 사용하기 때문에 세션 관련 정책을 꺼준다.(JSESSION ID를 안 만듦)
                .sessionManagement(session -> session.sessionCreationPolicy(
                        SessionCreationPolicy.STATELESS
                ))
                // 경로에 대한 제한을 적용
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/error").permitAll()
                        .requestMatchers("/swagger-ui.html", "/swagger-ui/**", "/v3/api-docs/**").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/auth/login").permitAll() // 로그인은 인증이 필요 없다.(인증 전에 호출되니까)
                        .requestMatchers(HttpMethod.POST, "/api/members").permitAll() // 회원 가입도 인증이 필요 없다.
                        // authenticated: 해당 경로 GET 요청 시인증이 필요하단 의미
                        .requestMatchers(HttpMethod.GET, "/api/members/me").authenticated()
                        /* 카테고리 */
                        // todo: 1. 모든 카테고리 목록 조회 -> permitAll
                        .requestMatchers(HttpMethod.GET, "/api/categories").permitAll()
                        /* 게시글 댓글, 문제 */
                        // todo: 1. AI 문제 생성 기능은 ADMIN 권한이 있어야 허용
                        .requestMatchers(HttpMethod.POST, "/api/posts/*/quizzes").hasRole(MemberRole.ADMIN.name())
                        // todo: 2. 게시글 목록, 상세, 댓글, 문제조회 -> permitAll
                        .requestMatchers(HttpMethod.GET, "/api/posts", "/api/posts/**").permitAll()
                        // 그 외 모든 경로는 인증을 요구한다.
                        .anyRequest().authenticated())
                //
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(jwtAuthenticationEntryPoint)
                        .accessDeniedHandler(jwtAccessDeniedHandler)
                )
                // JWT 필터 인증 처리
                // 1번 인자로 추가할 필터 , 2번 인자로 1번 필터 바로 뒤에 와야 할 필터
                .addFilterBefore(
                        new JwtAuthenticationFilter(jwtTokenProvider, renewThreshold),
                        UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    // 따로 분리해뒀던 PasswordConfig를 Security 안에서 쓸 거기 때문에 해당 클래스 내부로 옮겼다.
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // User Detail Service, Password Encoder 두 클래스의 Bean이 있으면
    // Spring이 DaoAuthenticationProvider와 ProviderManager를 만들어 줌
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) {
        return configuration.getAuthenticationManager();
    }
}
