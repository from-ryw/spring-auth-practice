package fromryw.springauth.domain.user.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import lombok.Getter;
import lombok.Setter;
import org.springframework.security.core.userdetails.User;

@Entity
@Getter
@Setter
public class UserEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true)
    private String username;
    private String password;

    // JPA 기본값(EnumType.ORDINAL)은 enum 순서에 따라 DB에 숫자로 저장되어 위험하므로
    // EnumType.STRING을 사용해 enum 이름을 문자열로 저장한다.
    @Enumerated(EnumType.STRING)
    private UserRole role;
}
