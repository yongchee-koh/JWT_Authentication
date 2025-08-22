package com.example.JWTAuthen.controller;

import com.example.JWTAuthen.jwt.JwtUtil;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {
    private final JwtUtil jwtUtil;
    public AuthController(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    // Define records inside the class
    // rather than define at local class, can also define in other folder and import it to here
    // These 2 java records used to map JSON <--> Java automatically via Jackson dependency
    record LoginRequest(String username, String password) {} // Represent incoming JSON body for login
    record TokenResponse(String token) {} // Represent outgoing JSON with the token


    // In PostMan, use /auth/login, insert the "username": "user", "password": "password" in JSON format, then click send
    // After that, it will display the generated token.
    // "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIiwiaWF0IjoxNzU1ODUxNTE5LCJleHAiOjE3NTU4NTUxMTl9.sL_3dl3Q85DLIQGD4epPXi3g6uE20yz-3QJ6hoUHJh8"
    public ResponseEntity<TokenResponse> login(@RequestBody LoginRequest req){
        if("user".equals(req.username()) && "password".equals(req.password())){
            return ResponseEntity.ok(new TokenResponse(jwtUtil.generate(req.username())));
                                        // JWT is created and wrapped it (token) into simple DTO
        }
        return ResponseEntity.status(401).build();
    }
}
