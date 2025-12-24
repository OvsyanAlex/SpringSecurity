package com.example.config;

import com.example.security.JwtConfigurer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

////Это кастомный конфигуратор, который:
////
////добавляет JWT-фильтр в security chain
////
////проверяет токен в каждом запросе
////
////если токен валиден → пользователь считается аутентифицированным
////
////💡 JWT-фильтр работает ДО контроллеров, на уровне фильтров.
@Configuration // содержит бины
@EnableWebSecurity // включает Spring Security, создаёт фильтровую цепочку
@EnableGlobalMethodSecurity(prePostEnabled = true) // разрешает использовать @PreAuthorize и @PostAuthorize на методах
public class SecurityConfig extends WebSecurityConfigurerAdapter{

    // кастомный фильтр JWT - вставляется в фильтровую цепочку через http.apply(jwtConfigurer)
    // Позволяет каждому запросу проверять токен перед обработкой контроллера
    private final JwtConfigurer jwtConfigurer;

    public SecurityConfig(JwtConfigurer jwtConfigurer) {
        this.jwtConfigurer = jwtConfigurer;
    }

    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
                .csrf().disable()// CSRF защита отключена, нет cookies/session
                .sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS) // Вся аутентификация через JWT, без сессий
                .and()
                .authorizeRequests()
                .antMatchers("/").permitAll() // главная страница доступна всем
                .antMatchers("/api/v1/auth/login").permitAll() // логин доступен всем
                .anyRequest()
                .authenticated()// остальные URL требуют аутентификации
                .and()
                .apply(jwtConfigurer);
    }

    // “экспорт” AuthenticationManager из security-инфраструктуры в Spring-контекст
    // принимает Authentication-запрос, возвращает аутентифицированный Authentication
    // Нужен, чтобы инжектить AuthenticationManager в REST-контроллер для логина authenticationManager.authenticate(...)
    @Bean
    @Override
    public AuthenticationManager authenticationManagerBean() throws Exception {
        return super.authenticationManagerBean();
    }
    // стратегия хеширования паролей, Security никогда не работает с паролями в чистом виде
    // Он решает 2 задачи:Как хранить пароль/Как сравнивать пароль при логине
    // BCrypt — стандарт де-факто 12 — сила хеширования (баланс безопасность / скорость)
    // Используется: при сохранении пользователя/при проверке пароля на логине
    // вызывается authenticationManager при логине authenticate() и passwordEncoder.matches(raw, encoded)
    // вызывается в коде только при сохранении пользователя
    @Bean
    protected PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }
}
