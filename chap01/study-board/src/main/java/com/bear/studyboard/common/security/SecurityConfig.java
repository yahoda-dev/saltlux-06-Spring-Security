package com.bear.studyboard.common.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean // 변환된 SecurityFilterChian 객체를 Spring Bean으로 등록(원래 동작하던 객체를 커스텀하여 갱신한 것)
    public SecurityFilterChain securityFilterChain(HttpSecurity http) {
        http.
                csrf(AbstractHttpConfigurer::disable) // CSRF 끄기
                // 요청 URL에 대한 접근 권한 설정(모든 요청은 로그인한 사용자만 접근할 수 있음)
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                // Spring Security에서 제공하는 기본 로그인 폼을 사용하는 함수
                .formLogin((Customizer.withDefaults()));
        return http.build();
    }
}
