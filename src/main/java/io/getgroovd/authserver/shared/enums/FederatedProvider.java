package io.getgroovd.authserver.shared.enums;

import java.util.Arrays;

/**
 * Fournisseurs d'identité externes (IDPs) supportés par la fédération.
 *
 * <p>Utilisé comme valeur de la colonne {@code provider} dans {@code federated_users}
 * via {@code @Enumerated(EnumType.STRING)}, et comme clé de routage dans le handler
 * de provisionnement JIT.
 *
 * <p>Chaque constante encapsule le {@code registrationId} déclaré dans {@code application.yaml}
 * sous {@code spring.security.oauth2.client.registration.<registrationId>}.
 */
public enum FederatedProvider {
    GOOGLE("google-idp"),
    FACEBOOK("facebook-idp");

    private final String registrationId;

    FederatedProvider(String registrationId) {
        this.registrationId = registrationId;
    }

    public String getRegistrationId() {
        return registrationId;
    }

    /**
     * Résout le {@link FederatedProvider} correspondant au {@code registrationId} Spring Security.
     *
     * @param registrationId l'identifiant du client OAuth2 (ex : {@code "google-idp"})
     * @return le provider correspondant
     * @throws IllegalArgumentException si aucun provider ne correspond
     */
    public static FederatedProvider fromRegistrationId(String registrationId) {
        return Arrays.stream(values())
                .filter(p -> p.registrationId.equals(registrationId))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException(
                        "Unknown federated provider: " + registrationId));
    }
}
