package com.bear.studyboard.common.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) {
        http.
                csrf(AbstractHttpConfigurer::disable) // CSRF 끄기
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .formLogin((Customizer.withDefaults()));
        return http.build();
    }
}
