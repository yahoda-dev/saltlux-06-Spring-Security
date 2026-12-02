package com.bear.studyboard.member.dto;


import lombok.*;

@Getter
@Setter
@ToString
@NoArgsConstructor
@AllArgsConstructor
public class LoginResponseDTO {
    /// 권한
    private String grantType;
    /// 액세스 토큰
    private String accessToken;
    /// 액세서 토큰 만료 기한
    private long accessTokenExpiresIn;
    /// 멤버 정보
    private MemberAccountResponseDTO member;

    public static LoginResponseDTO of(String accessToken, long accessTokenExpiresIn, MemberAccountResponseDTO member) {
        return new LoginResponseDTO(
                "Bearer",
                accessToken,
                accessTokenExpiresIn,
                member
        );
    }
}
