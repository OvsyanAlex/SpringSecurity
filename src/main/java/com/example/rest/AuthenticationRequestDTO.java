package com.example.rest;

import lombok.Getter;
import lombok.Setter;

@Setter
@Getter
public class AuthenticationRequestDTO {
    private String login;
    private String password;
}
