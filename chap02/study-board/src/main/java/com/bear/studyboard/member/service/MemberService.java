package com.bear.studyboard.member.service;

import com.bear.studyboard.common.error.BusinessException;
import com.bear.studyboard.common.error.ErrorCode;
import com.bear.studyboard.common.security.jwt.JwtTokenProvider;
import com.bear.studyboard.member.dto.LoginMemberRequestDTO;
import com.bear.studyboard.member.dto.LoginResponseDTO;
import com.bear.studyboard.member.dto.MemberAccountResponseDTO;
import com.bear.studyboard.member.dto.RegisterMemberRequestDTO;
import com.bear.studyboard.member.entity.Member;
import com.bear.studyboard.member.repository.MemberRepository;
import lombok.RequiredArgsConstructor;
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
}
