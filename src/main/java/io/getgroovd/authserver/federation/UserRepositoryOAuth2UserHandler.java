package io.getgroovd.authserver.federation;


import io.getgroovd.authserver.entities.users.GoogleUserEntity;
import io.getgroovd.authserver.repositories.GoogleUserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.util.function.Consumer;

/**
 * Handler de provisionnement JIT (Just-In-Time) pour les utilisateurs OAuth2.
 *
 * <p>Implémente {@link Consumer}{@code <OAuth2User>} pour être branché sur
 * {@link FederatedIdentityAuthenticationSuccessHandler} ou {@link FederatedIdentityConfigurer}.
 * À chaque login via un fournisseur externe (Google…), ce handler vérifie si l'utilisateur
 * existe déjà en base de données ({@code google_users}) et le persiste s'il est nouveau.
 *
 * <p>Flux de provisionnement :
 * <pre>
 * Login Google réussi → OidcUser reçu
 *   → findByEmail(user.getName())   [par email = attribut "name" Google = email]
 *   → Si absent : GoogleUserEntity.fromOauth2User(user) → save()
 *   → Si présent : log "Welcome {given_name}"
 * </pre>
 *
 */
@Slf4j
@RequiredArgsConstructor
public final class UserRepositoryOAuth2UserHandler
        implements Consumer<OAuth2User> {
    private final GoogleUserRepository googleUserRepository;

    /**
     * Provisionne l'utilisateur OAuth2 en base lors de sa première connexion.
     *
     * @param user le principal OAuth2 retourné par le fournisseur externe (Google…)
     */
    @Override
    public void accept(OAuth2User user) {
        // Capture user in a local data store on first authentication
        if (this.googleUserRepository.findByEmail(user.getName()).isEmpty()) {
            GoogleUserEntity googleUser = GoogleUserEntity.fromOauth2User(user);
            log.info(googleUser.toString());
            this.googleUserRepository.save(googleUser);
        } else {
            log.info("Welcome {}", user.getAttributes().get("given_name"));
        }
    }

}