package io.getgroovd.authserver.federation;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Getter;
import lombok.Setter;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;

import java.io.IOException;
import java.util.function.Consumer;

/**
 * Handler de succès d'authentification pour la fédération d'identité.
 *
 * <p>Implémente le pattern délégué : après un login OAuth2/OIDC réussi, dispatche
 * le principal vers le handler approprié (OIDC ou OAuth2 pur), puis délègue la
 * redirection à {@link SavedRequestAwareAuthenticationSuccessHandler} pour renvoyer
 * l'utilisateur vers sa destination originale.
 *
 * <p>Par défaut :
 * <ul>
 *   <li>{@code oauth2UserHandler} : no-op (aucun provisionnement automatique).</li>
 *   <li>{@code oidcUserHandler} : délègue vers {@code oauth2UserHandler}, car un
 *       {@link OidcUser} est aussi
 *       un {@link OAuth2User}.</li>
 * </ul>
 *
 * <p>Configurez {@code oauth2UserHandler} pour activer le provisionnement JIT :
 * <pre>{@code
 * handler.setOauth2UserHandler(new UserRepositoryOAuth2UserHandler(repo));
 * }</pre>
 */
@Getter @Setter
public final class FederatedIdentityAuthenticationSuccessHandler
        implements AuthenticationSuccessHandler {
    private final AuthenticationSuccessHandler delegate;
    private Consumer<OAuth2User> oauth2UserHandler;
    private Consumer<OidcUser> oidcUserHandler;

    /**
     * Crée le handler avec un délégué {@link SavedRequestAwareAuthenticationSuccessHandler}
     * et des handlers no-op par défaut.
     */
    public FederatedIdentityAuthenticationSuccessHandler() {
        this.delegate = new SavedRequestAwareAuthenticationSuccessHandler();
        this.oauth2UserHandler = (_) -> {};
        this.oidcUserHandler = (user) -> this.oauth2UserHandler.accept(user);
    }

    /**
     * Dispatche le principal authentifié vers le handler correspondant, puis délègue
     * la redirection.
     *
     * @param request        la requête HTTP
     * @param response       la réponse HTTP
     * @param authentication le token d'authentification post-login OAuth2/OIDC
     */
    @Override
    public void onAuthenticationSuccess(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull Authentication authentication) throws IOException, ServletException {
        if (authentication instanceof OAuth2AuthenticationToken) {
            if (authentication.getPrincipal() instanceof OidcUser) {
                this.oidcUserHandler.accept((OidcUser) authentication.getPrincipal());
            } else if (authentication.getPrincipal() != null) {
                this.oauth2UserHandler.accept((OAuth2User) authentication.getPrincipal());
            }
        }

        this.delegate.onAuthenticationSuccess(request, response, authentication);
    }

}
