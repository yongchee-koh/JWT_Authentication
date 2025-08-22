package com.example.JWTAuthen.config;

import com.example.JWTAuthen.jwt.JwtAuthFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
public class SecurityConfig {
    private final JwtAuthFilter jwtAuthFilter;
    public SecurityConfig(JwtAuthFilter jwtAuthFilter) {
        this.jwtAuthFilter = jwtAuthFilter;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable()) // prevent the attackers from executing unauthorized actions on behalf of the authenticated users
                                                                   // useful in web form to prevent hacker hack, but will make trouble for API (so need to be disabled)
                .authorizeHttpRequests(auth -> auth // endpoint is secured as authorizeHttpRequests has been used
                        .requestMatchers("/auth/login", "/public/**").permitAll() // everyone can call
                        // "/auth/login" : page for user to get token, so everyone should be able to access
                        .anyRequest().authenticated()) // any other request need JWT token (authentication)

                // By default, Spring Security expects username / password for login.
                // as this is JWT token-based auth, so need to run 'jwtAuthFilter' before the UsernamePasswordAuthenticationFilter.class
                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);
                                                // a build-in filter, just hook the JWT filter before it

                // Then, every request is intercepted
                // (filter checks the JWT token, validates it and sets the Authentication in the security context if valid)

                // UsernamePasswordAuthenticationFilter:  Every time the system will ask for Username and Password (in pop up alert window)
                // as 'addFilterBefore' has been used, and jwtAuthFilter will be run first,
                // which mean that the pop out alert window will not always appear for the user to keep repeating login,
                // as in the jwtAuthFilter have created Authentication once token is detected


        return http.build();
    }
}
