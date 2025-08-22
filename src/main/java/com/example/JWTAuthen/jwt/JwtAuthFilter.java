package com.example.JWTAuthen.jwt;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
public class JwtAuthFilter extends OncePerRequestFilter {
                                // extends this make Spring Security to run this filter before handling requests
    private final JwtUtil jwtUtil;
    public JwtAuthFilter(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil; // JWT token has been parsed and validate
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        String h = req.getHeader("Authorization"); // read the 'Authorization' HTTP header (where JWT tokens are usually sent)
                                                      // Example - Authorization: Bearer <jwt-token>
        if (h != null && h.startsWith("Bearer ")) { // Check that bearer token exist or not (the token always start with 'Bearer' word)
            String token = h.substring(7); // the actual jwt-token is start from index=7, (no 'Bearer ' word in token String)
            // SubString start from 'Bearer' word : 6 char + 1 space + token => token start with substring[7]
            try{
                String user = jwtUtil.username(token); // decode JWT and extract username claim, throw exception if token is invalid/expired
                var auth = new UsernamePasswordAuthenticationToken(
                        new User(user, "", List.of()), null, List.of()); // created for Spring Security, represent logged-in user
                            // User(userName, password, role)
                            // credentials is not required (null) - as already validated with JWT
                            // another List.of(): no authorize/roles is assigned, can be extended later
                auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(req)); // add details about the request (IP address/session ID)
                SecurityContextHolder.getContext().setAuthentication(auth); // store authentication in SecurityContext,
                // then the Spring Boot will know the user is authenticated
            } catch (Exception ignored) {
                // if the JWT validation fails, just ignore and continue without authentication (the request will become unauthenticated)
            }
        }
        chain.doFilter(req, res); // Whatever the token is valid or not, pass the request to the next filter
        // If authentication was set earlier, the user is logged in, otherwise, request will be anonymous
    }
}
