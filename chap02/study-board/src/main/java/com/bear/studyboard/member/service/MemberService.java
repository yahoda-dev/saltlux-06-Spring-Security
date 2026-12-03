package com.bear.studyboard.member.service;

import com.bear.studyboard.common.error.BusinessException;
import com.bear.studyboard.common.error.ErrorCode;
import com.bear.studyboard.common.security.jwt.JwtTokenProvider;
import com.bear.studyboard.common.security.userdetails.CustomUserDetails;
import com.bear.studyboard.member.dto.LoginMemberRequestDTO;
import com.bear.studyboard.member.dto.LoginResponseDTO;
import com.bear.studyboard.member.dto.MemberAccountResponseDTO;
import com.bear.studyboard.member.dto.RegisterMemberRequestDTO;
import com.bear.studyboard.member.entity.Member;
import com.bear.studyboard.member.repository.MemberRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class MemberService {

    private final MemberRepository memberRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider jwtTokenProvider;
    private final AuthenticationManager authenticationManager;

    @Transactional
    public MemberAccountResponseDTO register(RegisterMemberRequestDTO request) {

        if (memberRepository.existsByEmail(request.getEmail())) {
            throw new BusinessException(ErrorCode.MEMBER_EMAIL_DUPLICATE);
        }


        String passwordHash = encodeNewPassword(request.getPassword());
        System.out.println("passwordHash = " + passwordHash);


        Member member = new Member(request.getEmail(), passwordHash, request.getNickname(), LocalDateTime.now());

        Member savedMember = memberRepository.saveAndFlush(member);

        return MemberAccountResponseDTO.from(savedMember);

    }


    public String encodeNewPassword(String password) {
        try {
            return passwordEncoder.encode(password);
        } catch (IllegalArgumentException exception) {
            throw new BusinessException(ErrorCode.INVALID_INPUT, "비밀번호는 UTF-8기준 72바이트 이하여얗합니다..");
        }
    }

    // New Login 로직
    public LoginResponseDTO login(
            LoginMemberRequestDTO request
    ) {
        UsernamePasswordAuthenticationToken authRequest =
                UsernamePasswordAuthenticationToken.unauthenticated(request.getEmail(), request.getPassword());
        Authentication authentication;
        try {
            // 성공하면 인증된 토큰(principal = CustomUserDetails, credential = null, authenticated = true)
            // AuthenticationManager가 DaoAuthenticationProvider에 인증을 위임
            authentication = authenticationManager.authenticate(authRequest);
        } catch (DisabledException e) {
            throw new BusinessException(ErrorCode.MEMBER_WITHDRAWN); // CustomUserDetails의 isEnabled()가 false일 경우 발생
        } catch (BadCredentialsException e) {
            throw new BusinessException(ErrorCode.LOGIN_FAILED); // ID 혹은 PW 틀림
        }

        // 로그인 성공
        // 검증된 회원정보를 authentication에서 꺼내올 수 있다.
        CustomUserDetails user = (CustomUserDetails) authentication.getPrincipal();
        Member member = memberRepository.findById(user.getMemberId())
                .orElseThrow(() -> new BusinessException(ErrorCode.LOGIN_FAILED));

        String accessToken = jwtTokenProvider.createAccessToken(member.getId(), member.getEmail(), member.getMemberRole());

        // Spring Security를 사용하는 방식이 아닌 직접 로직을 구현하는 방식이다
        return LoginResponseDTO.of(
                accessToken,
                jwtTokenProvider.getAccessTokenExpiration(),
                MemberAccountResponseDTO.from(member));
    }


/* 12월 3일 수업 이전 코드
    public LoginResponseDTO login(LoginMemberRequestDTO request) {

        String email = request.getEmail();


        Member member = memberRepository.findByEmail(email)
                .orElseThrow(() -> new BusinessException(ErrorCode.LOGIN_FAILED));


        if (member.getDrawnAt() != null) {
            throw new BusinessException(ErrorCode.MEMBER_WITHDRAWN);
        }


        if (request.getPassword() == null || !passwordEncoder.matches(request.getPassword(), member.passwordHash())) {
            throw new BusinessException(ErrorCode.LOGIN_FAILED);
        }

        // 토큰 생성
        String accessToken = jwtTokenProvider.createAccessToken(member.getId(), member.getEmail(), member.getMemberRole());

        // Spring Security를 사용하는 방식이 아닌 직접 로직을 구현하는 방식이다
        return LoginResponseDTO.of(
                accessToken,
                jwtTokenProvider.getAccessTokenExpiration(),
                MemberAccountResponseDTO.from(member));
    }

 */
}
