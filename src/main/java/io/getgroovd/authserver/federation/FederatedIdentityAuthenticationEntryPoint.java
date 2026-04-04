package io.getgroovd.authserver.federation;

import io.getgroovd.authserver.shared.enums.Federated;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Getter;
import lombok.Setter;
import org.jspecify.annotations.NonNull;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.DefaultRedirectStrategy;
import org.springframework.security.web.RedirectStrategy;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;

/**
 * Point d'entrée d'authentification pour la fédération d'identité.
 *
 * <p>Intercepte les requêtes non authentifiées et, si le paramètre {@code idp}
 * est présent (ex : {@code ?idp=google-idp}), redirige directement vers l'URI
 * d'autorisation OAuth2 du fournisseur correspondant au lieu d'afficher la page
 * de login.
 *
 * <p>Flux :
 * <pre>
 * Requête non auth + ?idp=google-idp
 *   → findByRegistrationId("google-idp") [ClientRegistrationRepository]
 *   → redirect vers /oauth2/authorization/google-idp
 *   → Spring OAuth2 Client initie le flow Authorization Code
 * </pre>
 *
 * <p>Si le paramètre {@code idp} est absent ou inconnu, délègue à
 * {@link LoginUrlAuthenticationEntryPoint} pour afficher la page de login standard.
 */
@Getter @Setter
public final class FederatedIdentityAuthenticationEntryPoint
        implements AuthenticationEntryPoint {
    private final AuthenticationEntryPoint delegate;
    private final ClientRegistrationRepository clientRegistrationRepository;
    private final RedirectStrategy redirectStrategy;
    private String authorizationRequestUri;

    /**
     * Crée l'entry point avec la page de login de fallback et le repository de clients.
     *
     * @param loginPageUrl                 URL de la page de login affichée si {@code idp} est absent
     * @param clientRegistrationRepository repository pour résoudre le {@code registrationId}
     */
    public FederatedIdentityAuthenticationEntryPoint(
            String loginPageUrl,
            ClientRegistrationRepository clientRegistrationRepository) {
        this.redirectStrategy = new DefaultRedirectStrategy();
        this.delegate = new LoginUrlAuthenticationEntryPoint(loginPageUrl);
        this.clientRegistrationRepository = clientRegistrationRepository;
        this.authorizationRequestUri = OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI
                + "/{registrationId}";
    }

    /**
     * Redirige vers le fournisseur externe si {@code ?idp} est présent, sinon vers la page login.
     *
     * @param request                  la requête HTTP non authentifiée
     * @param response                 la réponse HTTP
     * @param authenticationException  l'exception qui a déclenché l'entry point
     */
    @Override
    public void commence(
            HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull AuthenticationException authenticationException)
            throws IOException, ServletException {
        String idp = request.getParameter(Federated.IDP.getValue());
        if (idp != null) {
            ClientRegistration clientRegistration = this.clientRegistrationRepository.findByRegistrationId(idp);
            if (clientRegistration != null) {
                String redirectUri = UriComponentsBuilder.newInstance()
                        .uri(new ServletServerHttpRequest(request).getURI())
                        .replacePath(this.authorizationRequestUri)
                        .buildAndExpand(clientRegistration.getRegistrationId())
                        .toUriString();
                this.redirectStrategy.sendRedirect(request, response, redirectUri);
                return;
            }
        }

        this.delegate.commence(request, response, authenticationException);
    }

}