package io.getgroovd.authserver.shared.enums;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * Grant types OAuth2 supportés par l'auth-server.
 * <p>Chaque constante encapsule la valeur string brute utilisée dans la configuration
 * des clients OAuth2 ({@link io.getgroovd.authserver.entities.clients.ClientEntity}).
 */
@Getter
@RequiredArgsConstructor
public enum OAuthGrantType {
    AUTHORIZATION_CODE("authorization_code"),
    REFRESH_TOKEN("refresh_token"),
    CLIENT_CREDENTIALS("client_credentials");

    private final String value;
}
