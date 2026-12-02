package com.bear.studyboard.common.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean // 변환된 SecurityFilterChian 객체를 Spring Bean으로 등록(원래 동작하던 객체를 커스텀하여 갱신한 것)
    public SecurityFilterChain securityFilterChain(HttpSecurity http) {
        http.
                csrf(AbstractHttpConfigurer::disable) // CSRF 끄기
                // 브라우저 기본 로그인 화면을 사용한다는 메서드, Basic 인증 팝업을 사용하지 않음
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                // chap2는 토큰 방식을 사용하기 때문에 세션 관련 정책을 꺼준다.(JSESSION ID를 안 만듦)
                .sessionManagement(session -> session.sessionCreationPolicy(
                        SessionCreationPolicy.STATELESS
                ))
                // 모든 요청에 대해 허용한다. todo:(추후 경로에 대한 제한을 적용할 것이다)
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }
}
