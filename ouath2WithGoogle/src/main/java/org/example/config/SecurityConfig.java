package org.example.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        // public landing page with the "Login with Google" link
                        .requestMatchers("/", "/index.html").permitAll()
                        // everything else requires an authenticated user
                        .anyRequest().authenticated()
                )
                // This single call wires up the entire authorization-code flow:
                //  - OAuth2AuthorizationRequestRedirectFilter on /oauth2/authorization/{id}
                //    (theory steps 1-2: builds the redirect to Google with state + PKCE)
                //  - OAuth2LoginAuthenticationFilter on /login/oauth2/code/{id}
                //    (theory steps 5-7: validates state, exchanges code for tokens
                //     server-to-server, verifies the id_token signature via Google's JWKS)
                .oauth2Login(oauth2 -> oauth2
                        // after a successful login, send the user here
                        .defaultSuccessUrl("/user", true)
                )
                .logout(logout -> logout
                        // kills OUR session cookie; the user stays logged in at Google
                        .logoutSuccessUrl("/")
                );

        return http.build();
    }
}
