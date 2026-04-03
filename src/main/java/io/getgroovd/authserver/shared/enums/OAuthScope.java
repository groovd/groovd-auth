package io.getgroovd.authserver.shared.enums;

/**
 * Scopes OAuth2/OIDC supportés par l'auth-server.
 * <p>Chaque constante encapsule la valeur string brute utilisée dans la configuration
 * des clients OAuth2 ({@link io.getgroovd.authserver.entities.clients.ClientEntity}).
 */
public enum OAuthScope {
    OPENID("openid"),
    PROFILE("profile"),
    EMAIL("email");

    private final String value;

    OAuthScope(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }
}
