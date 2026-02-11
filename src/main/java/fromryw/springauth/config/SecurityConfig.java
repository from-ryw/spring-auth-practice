package fromryw.springauth.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

@Configuration
public class SecurityConfig {

    @Value("${REMEMBER_ME_TOKEN_KEY}")
    private String rememberMeKey;

    // 비밀번호 암호화 Bean 등록
    // 비밀번호는 유출 시에 원문 값을 모르게 하기 위해 필수적으로 단방향 암호화를 진행해야 한다
    // 다양한 암호화 방식 중 BCrypt를 사용
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // Role Hierarchy 설정
    // → ADMIN 권한은 USER 권한을 포함하도록 설정
    // → ROLE_ADMIN 사용자는 ROLE_USER가 필요한 자원에도 접근 가능
    // → 권한 계층 구조를 정의하여 중복 권한 부여를 방지
    @Bean
    public RoleHierarchy roleHierarchy() {
        return RoleHierarchyImpl.withRolePrefix("ROLE_")
            .role("ADMIN").implies("USER")
            .build();
    }

    // 시큐리티 필터 구획을 내 마음대로 커스텀
    @Bean
    //public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception { //
    // → 과거에는 throws Exception 시그니처가 필요했으나, 최근 버전에서는 HttpSecurity 설정 메서드들이 checked exception을 던지지 않도록 변경됨
    // → 보안 설정은 런타임 중 복구하는 예외가 아니라, 구성 오류일 경우 애플리케이션 부팅 자체를 실패시키는 것이 적절하기 때문
    public SecurityFilterChain securityFilterChain(HttpSecurity http) {

        // CSRF 필터 설정
        http
            //.csrf(csrf -> csrf.disable())
            // → CSRF 보호를 완전히 비활성화
            // → 세션 기반(formLogin) 환경에서는 보안상 권장되지 않음
            // → REST API(JWT, Stateless) 환경에서 주로 사용

            //.csrf(Customizer.withDefaults())
            // → Spring Security의 기본 CSRF 설정 사용 (기본값)
            // → POST/PUT/DELETE 요청 시 CSRF 토큰을 요구

            .csrf(csrf -> csrf.ignoringRequestMatchers("/logout"))
            // → "/logout" 경로에 대해서만 CSRF 검증을 하지 않도록 예외 처리
            // → 기본적으로 로그아웃은 POST + CSRF 토큰이 필요함
        ;

        // 로그인 필터 설정
        http
            // 폼 기반 로그인을 사용하겠다는 설정
            // → UsernamePasswordAuthenticationFilter 활성화
            // → /login으로 들어오는 로그인 요청을 가로채 인증 처리
            .formLogin(login -> login

                    // 로그인 처리 URL (POST)
                    // → 컨트롤러를 거치지 않고 Spring Security 필터가 직접 처리
                    // 주의: 해당 URL에 Controller 메서드를 만들면 안 됨
                    .loginProcessingUrl("/login")

                    // 로그인 페이지 URL (GET)
                    // → 인증되지 않은 사용자가 보호된 자원 접근 시 리다이렉트됨
                    // 주의: 반드시 Controller가 존재해야 함
                    .loginPage("/login")
            );

        // Remember-Me 설정
        // → 로그인 시 '로그인 유지' 체크박스를 선택하면
        //   세션이 만료되더라도 일정 기간 동안 자동 로그인 유지
        // 1️. HTTPS 설정 필수
        //  → Remember-Me는 쿠키 기반이므로 반드시 HTTPS 환경에서 사용해야 보안 유지 가능
        //  → HTTP 환경에서는 쿠키 탈취 위험 존재
        // 2️. 세션 시간 증가 없이 장기 로그인 유지 가능
        //  → 세션 시간을 길게 설정하면 서버 메모리 사용량 증가
        //  → Remember-Me는 세션이 만료되어도 토큰 기반으로 인증을 재구성하므로
        //  → 서버 부담을 크게 늘리지 않고 장기 로그인 구현 가능
        http
            .rememberMe(me -> me

                // Remember-Me 토큰 생성 시 사용할 고유 키
                // → 토큰 위변조 방지를 위한 서버 측 암호화 키
                // → 운영 환경에서는 외부 설정(환경 변수 등)으로 분리하는 것이 권장됨
                .key(rememberMeKey)

                // 로그인 유지 체크박스의 name 값
                // → form 태그에서 <input type="checkbox" name="remember-me"> 와 일치해야 함
                .rememberMeParameter("remember-me")

                // 토큰 유효 기간 (초 단위)
                // → 2주 = 2 * 7일 * 24시간 * 60분 * 60초
                .tokenValiditySeconds(2 * 7 * 24 * 60 * 60)
            );

        // 인가 필터에 대한 설정
        // 참고1(메소드 별로 나누는 방법): .requestMatchers(HttpMethod.GET, "/").permitAll()
        // 참고2:
        // Security 필터에서는 ROLE 단위로 1차 인가(접근 가능 여부)를 판단하고,
        // 컨트롤러/서비스 로직에서는 현재 로그인한 사용자(username)를 기준으로
        // 실제 데이터 접근 권한을 세부적으로 검증한다.
        http.authorizeHttpRequests(auth -> auth

                // "/" : 메인 페이지
                // → 로그인 여부와 관계없이 누구나 접근 가능
                .requestMatchers("/").permitAll()

                // "/join" : 회원가입 페이지
                // → 비로그인 사용자도 접근해야 하므로 permitAll
                .requestMatchers("/join").permitAll()

                // "/login" : 로그인 페이지
                // → 인증되지 않은 사용자가 접근해야 하므로 permitAll
                .requestMatchers("/login").permitAll()

                // "/user" : 일반 사용자 페이지
                // → USER 또는 ADMIN 권한이 있어야 접근 가능
                // ※ hasAnyRole("USER")는 내부적으로 "ROLE_USER" 권한을 찾음
                //.requestMatchers("/user").hasAnyRole("USER", "ADMIN") // Role Hierarchy를 통해 ADMIN이 없어도 되므로 아래와 같이 작성
                .requestMatchers("/user").hasAnyRole("USER")

                // "/admin" : 관리자 페이지
                // → ADMIN 권한이 있어야 접근 가능
                // ※ hasRole("ADMIN")은 내부적으로 "ROLE_ADMIN"을 찾음
                //.requestMatchers("/admin").hasRole("ADMIN") // 기본 hasRole("ADMIN") 대신 Custom AuthorizationManager 사용하므로 아래와 같이 작성
                .requestMatchers("/admin").access(customAuthorizationManager())

                // 위에서 명시하지 않은 모든 요청은 전부 차단
                // → 허용한 URL만 열어두는 화이트리스트 기반 보안 방식
                .anyRequest().denyAll()
            );

        /* ※ 참고: 세션 설정 (현재는 사용하지 않음)
         * → SessionCreationPolicy.STATELESS: 서버가 세션을 생성하거나 사용하지 않도록 설정
         * → JWT 기반 인증처럼 서버에 상태를 저장하지 않는 Stateless(무상태) 인증 방식에서 사용
         * → 세션을 사용하지 않으므로 JSESSIONID 쿠키가 생성되지 않으며, 인증 정보는 매 요청마다 토큰을 통해 전달되어야 함
         * → 현재 프로젝트는 formLogin 기반(세션 기반 인증)이므로 STATELESS 설정을 사용하지 않아 주석 처리
         */
        // http
        //     .sessionManagement(session -> session
        //         .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        //     );

        // 최종 빌드
        return http.build();
    }

    // Custom AuthorizationManager
    // → 현재 로그인한 사용자가 ROLE_ADMIN 권한을 가지고 있는지 검사
    // → 권한이 있으면 접근 허용, 없으면 403 반환
    // → hasRole("ADMIN")을 직접 구현한 형태
    private AuthorizationManager<RequestAuthorizationContext> customAuthorizationManager() {
        return (authentication,context) -> {
            boolean allowed =
                authentication.get().getAuthorities().stream()
                    .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));

            return new AuthorizationDecision(allowed);
        };
    }
}
