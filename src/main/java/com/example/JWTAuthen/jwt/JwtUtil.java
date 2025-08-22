package com.example.JWTAuthen.jwt;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.Date;

@Component
public class JwtUtil {

    // In real application must not hard code this, should be load the key from the application properties.

    // private final Key key = Keys.hmacShaKeyFor("change-this-secret-key-change-this-secret-key".getBytes());

    // secret key is generated using HMAC SHA-256
    // the string "change-this-secret-key-change-this-secret-key" is the secret (must long enough for the HMAC SHA-256)
    // the convert into byte array

    // private final long expMs = 3600_000; // Token will be expired in 3600,000 milliseconds (1 hour)

    // Pass data from the application.properties (need constructor)
    private final Key key;
    private final long expMs;
    public JwtUtil(@Value("${jwt.secret}") String secret, // data passed from application.properties
                   @Value("${jwt.expiration}") long expMs) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes());
        this.expMs = expMs;
    }


    // Generate JWT
    public String generate(String username){
        return Jwts.builder() // start building JWT
                .setSubject(username) // store username inside the token
                .setIssuedAt(new Date()) //sets the time the token has been created
                .setExpiration(new Date(System.currentTimeMillis() + expMs)) // sets when the token will be expired
                .signWith(key, SignatureAlgorithm.HS256) // signs JWT with your secret key using HMAC SHA-256
                .compact(); // finalize & return the token as String
    }

    // If token was generated for 'John' then this method will return 'John'
    public String username(String token){
        return Jwts.parser() // creates a parser to validate and decode the JWT
                .setSigningKey(key) // tells JWT which key to use for validation
                .build()
                .parseClaimsJws(token) // parse the token, verifies the signature and extracts the claims (payload)
                .getBody().getSubject(); // retrieve the username(claim) stored in the token.
    }


}
