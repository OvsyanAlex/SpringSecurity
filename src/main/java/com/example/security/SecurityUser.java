package com.example.security;


import com.example.model.Status;
import com.example.model.User;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.List;

// SecurityUser — это адаптер между доменной моделью (User) и инфраструктурой безопасности (Spring Security)
// Этот объект можно использовать как аутентифицированного пользователя
// password - хранится в захешированном виде Spring Security сравнивает его через PasswordEncoder
// List<SimpleGrantedAuthority> права доступа - роли, активен ли аккаунт, совпадает ли пароль

public class SecurityUser implements UserDetails {
    private final String username;
    private final String password;
    private final List<SimpleGrantedAuthority> authorities;
    private final boolean isActive;

    public SecurityUser(String username, String password, List<SimpleGrantedAuthority> authorities, boolean isActive) {
        this.username = username;
        this.password = password;
        this.authorities = authorities;
        this.isActive = isActive;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return isActive;
    }

    @Override
    public boolean isAccountNonLocked() {
        return isActive;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return isActive;
    }

    @Override
    public boolean isEnabled() {
        return isActive;
    }

    public static UserDetails fromUser(User user) {
        // Проверяем статус пользователя
        boolean isActive = user.getStatus() == Status.ACTIVE;

        // Создаём UserDetails через Builder
        return org.springframework.security.core.userdetails.User
                .withUsername(user.getEmail()) // username = email
                .password(user.getPassword())  // хешированный пароль
                .authorities(user.getRole().getAuthorities()) // права доступа
                .accountExpired(!isActive)       // если не активен → expired
                .accountLocked(!isActive)        // если не активен → locked
                .credentialsExpired(!isActive)   // если не активен → credentials expired
                .disabled(!isActive)             // если не активен → disabled
                .build();
    }
}
