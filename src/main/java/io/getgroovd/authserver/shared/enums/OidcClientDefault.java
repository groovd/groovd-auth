package io.getgroovd.authserver.shared.enums;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * Constantes du client OAuth2 OIDC par défaut provisionné au démarrage.
 * <p>Utilisé par {@link io.getgroovd.authserver.bootstrap.ConfigureDataSample}
 * pour créer le client {@code oidc-client} s'il n'existe pas encore en base.
 */
@Getter
@RequiredArgsConstructor
public enum OidcClientDefault {
    CLIENT_ID("oidc-client"),
    CLIENT_SECRET("secret"),
    REDIRECT_URI("https://oauthdebugger.com/debug");

    private final String value;
}
