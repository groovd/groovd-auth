package io.getgroovd.authserver.domain;

import lombok.*;
import java.util.Set;

/**
 * DTO (Data Transfer Object) pour la création d'un client OAuth2 via l'API REST.
 *
 * <p>Ce DTO est désérialisé depuis le body JSON de {@code POST /clients}. Il transporte
 * les informations nécessaires à l'enregistrement d'un nouveau client OAuth2.</p>
 *
 * <p><strong>Pourquoi Set&lt;String&gt; et pas les types Spring Security ?</strong><br>
 * Jackson ne sait pas désérialiser {@code "authorization_code"} vers {@code AuthorizationGrantType}
 * sans configuration custom. On utilise des {@code String} dans le DTO et la conversion
 * vers les types Spring Security se fait dans {@code ClientServiceImpl}.</p>
 *
 * <p><strong>Exemple de payload JSON :</strong></p>
 * <pre>{@code
 * {
 *   "clientId": "my-app",
 *   "clientSecret": "secret",
 *   "clientName": "My Application",
 *   "clientAuthenticationMethods": ["client_secret_basic"],
 *   "authorizationGrantTypes": ["authorization_code", "refresh_token"],
 *   "redirectUris": ["http://localhost:3000/callback"],
 *   "scopes": ["openid", "profile"],
 *   "requireProofKey": true
 * }
 * }</pre>
 *
 * <p><strong>requireProofKey :</strong><br>
 * Activer PKCE ({@code true}) est recommandé pour toutes les applications publiques
 * (SPAs, mobile) qui ne peuvent pas garder un secret en sécurité. Pour les backends
 * (client_credentials), ce n'est généralement pas nécessaire.</p>
 */
@Builder
@Getter @Setter
@NoArgsConstructor @AllArgsConstructor
public class ClientCreateRequest {
    private String clientId;
    private String clientSecret;
    private String clientName;
    private Set<String> clientAuthenticationMethods;
    private Set<String> authorizationGrantTypes;
    private Set<String> redirectUris;
    private Set<String> scopes;
    private Boolean requireProofKey;


}
