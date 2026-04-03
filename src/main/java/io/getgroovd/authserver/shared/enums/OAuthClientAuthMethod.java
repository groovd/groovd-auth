package io.getgroovd.authserver.shared.enums;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * Méthodes d'authentification client OAuth2 supportées par l'auth-server.
 * <p>Chaque constante encapsule la valeur string brute utilisée dans la configuration
 * des clients OAuth2 ({@link io.getgroovd.authserver.entities.clients.ClientEntity}).
 */
@Getter
@RequiredArgsConstructor
public enum OAuthClientAuthMethod {
    CLIENT_SECRET_BASIC("client_secret_basic"),
    CLIENT_SECRET_POST("client_secret_post"),
    NONE("none");

    private final String value;
}
