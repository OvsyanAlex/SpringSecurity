package com.example.security;


import io.jsonwebtoken.*;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;
import javax.servlet.http.HttpServletRequest;
import java.util.Base64;
import java.util.Date;

// Этот класс выполняет три основные функции:
// Создание JWT (createToken)
// Проверка валидности JWT (validateToken)
// Построение Spring Security Authentication из JWT (getAuthentication)

// ЖЦ при запросе
// Клиент отправляет JWT
// Фильтр безопасности берёт токен через resolveToken
// Проверяет валидность validateToken
// Создаёт Authentication через getAuthentication
// Кладёт Authentication в SecurityContext
// Spring Security проверяет права через GrantedAuthority (авторизация)

@Component
public class JwtTokenProvider {

   // Используется для загрузки полного объекта пользователя из БД по одному из полей
    private final UserDetailsService userDetailsService;

    // Секретная строка для подписи JWT. После @PostConstruct она кодируется в Base64 для безопасности.
    @Value("${jwt.secret}")
    private String secretKey;

    // Имя HTTP заголовка, в котором клиент передаёт JWT (Authorization).
    @Value("${jwt.header}")
    private String authorizationHeader;

    // Время жизни токена. Используется при создании JWT (exp claim).
    @Value("${jwt.expiration}")
    private long validityInMilliseconds;

    public JwtTokenProvider(@Qualifier("userDetailsServiceImpl") UserDetailsService userDetailsService) {
        this.userDetailsService = userDetailsService;
    }

    // метод вызывается после создания Spring bean. Кодирует секрет в Base64, потому что библиотека JJWT ожидает строку в этом формате
    // Делает секрет безопаснее и совместимым с алгоритмом HS256
    @PostConstruct
    protected void init() {
        secretKey = Base64.getEncoder().encodeToString(secretKey.getBytes());
    }

    public String createToken(String username, String role) {
        Claims claims = Jwts.claims().setSubject(username);
        claims.put("role", role);
        Date now = new Date();
        Date validity = new Date(now.getTime() + validityInMilliseconds * 1000);

        return Jwts.builder()
                .setClaims(claims)
                .setIssuedAt(now)
                .setExpiration(validity)
                .signWith(SignatureAlgorithm.HS256, secretKey)
                .compact();
    }

    public boolean validateToken(String token) {
        try {
            Jws<Claims> claimsJws = Jwts.parser().setSigningKey(secretKey).parseClaimsJws(token);
            return !claimsJws.getBody().getExpiration().before(new Date());
        } catch (JwtException | IllegalArgumentException e) {
            throw new JwtAuthenticationException("JWT token is expired or invalid", HttpStatus.UNAUTHORIZED);
        }
    }

    // Создаём Authentication объект:
    //principal → UserDetails
    //credentials → пусто (уже аутентифицирован)
    //authorities → роли пользователя
    // Этот объект потом кладётся в SecurityContext, чтобы Spring Security мог использовать @PreAuthorize и фильтры авторизации
    public Authentication getAuthentication(String token) {
        UserDetails userDetails = this.userDetailsService.loadUserByUsername(getUsername(token));
        return new UsernamePasswordAuthenticationToken(userDetails, "", userDetails.getAuthorities());
    }

    public String getUsername(String token) {
        return Jwts.parser().setSigningKey(secretKey).parseClaimsJws(token).getBody().getSubject();
    }

    // Берёт JWT из HTTP-заголовка (Authorization или кастомного)
    //Используется фильтром безопасности, чтобы понять, есть ли токен в запросе
    public String resolveToken(HttpServletRequest request) {
        return request.getHeader(authorizationHeader);
    }
}
