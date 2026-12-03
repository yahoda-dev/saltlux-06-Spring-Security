package com.bear.studyboard.common.security.userdetails;

import com.bear.studyboard.member.entity.Member;
import lombok.Getter;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.List;

// Spring Security가 이해하는 사용자 모양으로 Member를 감싸는 것
@Getter
public class CustomUserDetails implements UserDetails {
    // UserDetails에 들어올 정보는 한 번 들어온 뒤 변경되면 안 되기 때문에 final로 선언한다.
    // Entity를 그대로 가져오는 것이 아니라 필요한 값만 작성한다.
    private final Long memberId;
    private final String email;
    private final String password;
    private final String role; // MemberEntity에서는 ADMIN, MEMBER
    private final boolean withdrawn;

    // 로그인 시도 -> ID, PW 확인 -> 멤버 정보(Member Entity)를 가져옴 ->
    // 엔티티를 UserDetails 형태로 변환 -> SecurityContext에 넣어둔다.(Controller에서 접근 가능)
    public CustomUserDetails(Member member) {
        this.memberId = member.getId();
        this.email = member.getEmail();
        this.password = member.passwordHash();
        // ROLE의 경우 Spring Security 관례에 따라 `ROLE_` 접두어를 추가
        this.role = "ROLE_" + member.getMemberRole().name();
        this.withdrawn = member.getDrawnAt() != null;
    }

    public CustomUserDetails(Long memberId, String email, String role) {
        this.memberId = memberId;
        this.email = email;
        this.password = null;
        this.role = role;
        this.withdrawn = false;
    }

    // 사용자의 권한 목록
    // 여기서 반환되는 값(권한 목록)으로 시큐리티 인가 설정이 된다.
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return List.of(new SimpleGrantedAuthority(role));
    }

    @Override
    public @Nullable String getPassword() {
        return password;
    }


    // 회원 이름이 아니다. ID같은 값이다.
    // 스프링 시큐리티에서 username은 로그인 아이디(사용자를 식별 가능한 고유한 코드)이기 때문에
    // 헷갈리지 않게 DTO를 만들 때도 User가 아니라 Member로 지엇던 것이다.
    @Override
    public String getUsername() {
        return email;
    }

    // 탈퇴한 회원은 사용할 수 없는 계정으로 판단하여
    // 로그인 시도 시 disabledException을 발생시킴
    @Override
    public boolean isEnabled() {
        return !withdrawn;
    }
}
