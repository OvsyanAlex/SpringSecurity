package com.example.security;


import com.example.model.User;
import com.example.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

 // Spring создаёт bean класса, кладёт в ApplicationContext, даёт ему имя userDetailsServiceImpl - можно явно указать какой использовать
 //UserDetailsService — точка входа Spring Security в  БД
 // Он обязан вернуть UserDetails
 // Это адаптер между твоей моделью и Security
@Service("userDetailsServiceImpl")
// Реализация интерфейса UserDetailsService — для аутентификации пользователей
public class UserDetailsServiceImpl implements UserDetailsService {

    private final UserRepository userRepository;

    @Autowired
    public UserDetailsServiceImpl(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    // вызывается автоматически, когда: пользователь отправляет /login
    // или используется httpBasic() или JWT-фильтр или OAuth2
     // Метод loadUserByUsername ищет пользователя в базе
    // Spring Security работает с объектом типа UserDetails -> используем адаптер SecurityUser который имплементит UserDetails
    // нельзя возвращать null, либо объект, либо экскпшн
    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        User user = userRepository.findByEmail(email).orElseThrow(()-> new UsernameNotFoundException("User doesn't exists"));
        return SecurityUser.fromUser(user);
    }
}
