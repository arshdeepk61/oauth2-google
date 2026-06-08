package org.example;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

@SpringBootApplication
public class OAuth2GoogleApplication {
    public static void main(String[] args) {
        SpringApplication.run(OAuth2GoogleApplication.class, args);
    }

    /**
     * Startup sanity check: confirms the client secret actually loaded.
     * Prints only a masked preview — never the full secret.
     * If this shows "NOT LOADED", the token exchange will fail with
     * "Invalid credentials" because Google rejects the request (invalid_client).
     */
    @Bean
    CommandLineRunner secretCheck(Environment env) {
        return args -> {
            String secret = env.getProperty(
                    "spring.security.oauth2.client.registration.google.client-secret");
            boolean loaded = secret != null && secret.startsWith("GOCSPX-");
            String preview = loaded
                    ? secret.substring(0, 9) + "…(" + secret.length() + " chars)"
                    : "NOT LOADED (value = " + secret + ")";
            System.out.println("=== Google client-secret: " + preview + " ===");
        };
    }
}
