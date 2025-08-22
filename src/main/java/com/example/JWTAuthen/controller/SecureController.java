package com.example.JWTAuthen.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SecureController {

    // After get the token from the POST /auth/login
    // In the Header option in Postman, insert Key as Authentication, Value as Bearer<space><generated Token>,
    // then run /api/secret, will get the correct output
    @GetMapping("/api/secret")
    public String secret() {
        return "jwt-protected";
    }
}
