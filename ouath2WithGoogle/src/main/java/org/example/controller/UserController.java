package org.example.controller;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
public class UserController {

    /**
     * Who is logged in?
     * <p>
     * Because our scopes include "openid", Spring builds an {@link OidcUser}
     * (not a plain OAuth2User) from the verified id_token claims —
     * the OIDC part of the theory (section 5).
     */
    @GetMapping("/user")
    public Map<String, Object> user(@AuthenticationPrincipal OidcUser principal) {
        Map<String, Object> body = new LinkedHashMap<>();
        // "sub" is the stable unique ID — use this as the user key, never email
        body.put("sub", principal.getSubject());
        body.put("name", principal.getFullName());
        body.put("email", principal.getEmail());
        body.put("picture", principal.getPicture());
        body.put("authorities", principal.getAuthorities().toString());
        return body;
    }

    /**
     * The raw id_token claims, exactly as Google signed them —
     * compare with the example payload from the theory lesson (section 4).
     */
    @GetMapping("/user/claims")
    public Map<String, Object> claims(@AuthenticationPrincipal OidcUser principal) {
        return principal.getIdToken().getClaims();
    }

    /**
     * The tokens Spring is holding server-side for this user.
     * Note: the browser never saw these — only the session cookie (theory step 8).
     */
    @GetMapping("/user/tokens")
    public Map<String, Object> tokens(
            @RegisteredOAuth2AuthorizedClient("google") OAuth2AuthorizedClient client,
            @AuthenticationPrincipal OidcUser principal) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("accessToken", client.getAccessToken().getTokenValue());
        body.put("accessTokenExpiresAt", client.getAccessToken().getExpiresAt());
        body.put("refreshToken", client.getRefreshToken() != null
                ? client.getRefreshToken().getTokenValue()
                : "none (Google only sends one when access_type=offline)");
        body.put("idToken", principal.getIdToken().getTokenValue());
        return body;
    }
}
