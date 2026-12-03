package com.bear.studyboard.common.security.userdetails;

import com.bear.studyboard.member.entity.Member;
import com.bear.studyboard.member.repository.MemberRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

// 우리 DB에 접근하는 방법을 Security가 모르기 때문에 알려주기 위한 클래스
// UserDetails 정보를 찾아오면, Password 비교는 Provider가 진행한다.
@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {
    private final MemberRepository memberRepository;

    // DB에서 username(id) 기반으로 회원 정보를 찾아오는 메서드
    // 우린 식별값(id)를 email로 지정해서 헷갈리지 않게 인자명도 email로 한다.
    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        Member member = memberRepository.findByEmail(email)
                .orElseThrow(
                        () -> new UsernameNotFoundException("회원을 찾을 수 없습니다."));

        CustomUserDetails customUserDetails = new CustomUserDetails(member);
        return customUserDetails;
    }
}
