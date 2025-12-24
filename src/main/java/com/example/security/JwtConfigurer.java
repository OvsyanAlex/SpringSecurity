package com.example.security;


import org.springframework.security.config.annotation.SecurityConfigurerAdapter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.stereotype.Component;


// вставляет JWT-фильтр в цепочку фильтров - только подключает механизм
// находит @Configuration - читает @Bean - регистрирует security-настройки - строит security filter chain
// не бизнес-логика, а инициализация инфраструктуры
// Этот класс один раз при старте приложения настраивает всю security-инфраструктуру (фильтры, менеджеры, энкодеры),
// а его бины затем используются Spring Security и контроллерами при логине и обработке запросов
@Component
public class JwtConfigurer extends SecurityConfigurerAdapter<DefaultSecurityFilterChain, HttpSecurity> {
    private final JwtTokenFilter jwtTokenFilter;

    public JwtConfigurer(JwtTokenFilter jwtTokenFilter) {
        this.jwtTokenFilter = jwtTokenFilter;
    }

    @Override
    public void configure(HttpSecurity httpSecurity) {
        // Вставь JwtTokenFilter перед стандартным фильтром логина по username/password
        // JWT имеет приоритет над логином
        // JWT — это уже аутентифицированный пользователь, а UsernamePasswordAuthenticationFilter — это попытка залогиниться
        httpSecurity.addFilterBefore(jwtTokenFilter, UsernamePasswordAuthenticationFilter.class);
    }
}
