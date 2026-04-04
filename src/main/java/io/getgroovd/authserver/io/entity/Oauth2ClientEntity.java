package io.getgroovd.authserver.io.entity;

import java.time.Instant;
import java.util.Set;

import jakarta.persistence.*;
import lombok.*;

/**
 * Entité JPA représentant un client OAuth2 enregistré en base de données.
 *
 * <p>Un client OAuth2 est une application tierce (SPA, mobile, backend) qui délègue
 * l'authentification à ce serveur d'autorisation. Chaque client possède un identifiant
 * ({@code clientId}), un secret, et un ensemble de droits qui définissent ce qu'il
 * peut demander.</p>
 *
 * <p><strong>Pourquoi Set&lt;String&gt; et pas les types Spring Security ?</strong><br>
 * {@code ClientAuthenticationMethod} et {@code AuthorizationGrantType} sont des classes
 * Spring Security que Hibernate ne sait pas mapper en colonnes SQL. On stocke donc
 * les valeurs textuelles ({@code "client_secret_basic"}, {@code "authorization_code"}...)
 * et la conversion vers les types Spring est faite au moment de la lecture,
 * dans {@code ClientServiceImpl.toRegisteredClient()}.</p>
 *
 * <p><strong>@ElementCollection :</strong><br>
 * Les {@code Set<String>} sont des collections simples sans entité propre. JPA les
 * persiste dans des tables dédiées via {@code @ElementCollection} + {@code @CollectionTable}.
 * Chaque table est liée à la table {@code clients} par une clé étrangère {@code client_id}.</p>
 *
 * <p><strong>Tables créées :</strong></p>
 * <ul>
 *   <li>{@code clients} — table principale</li>
 *   <li>{@code client_authentication_methods} — méthodes d'auth ({@code client_secret_basic}, {@code none}...)</li>
 *   <li>{@code client_authorization_grant_types} — types de grant ({@code authorization_code}, {@code refresh_token}...)</li>
 *   <li>{@code client_redirect_uris} — URIs de redirection autorisées</li>
 *   <li>{@code client_scopes} — scopes autorisés ({@code openid}, {@code profile}...)</li>
 * </ul>
 */
@Entity
@Table(name = "clients")
@Builder
@Getter @Setter
@AllArgsConstructor @NoArgsConstructor
public class Oauth2ClientEntity {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String clientId;
    private Instant clientIdIssuedAt;
    private String clientSecret;
    private Instant clientSecretExpiresAt;
    private String clientName;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "client_authentication_methods", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "authentication_method")
    private Set<String> clientAuthenticationMethods;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "client_authorization_grant_types", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "authorization_grant_type")
    private Set<String> authorizationGrantTypes;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "client_redirect_uris", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "redirect_uri")
    private Set<String> redirectUris;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "client_scopes", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "scope")
    private Set<String> scopes;

    @Column(length = 1000)
    private String postLogoutRedirectUris;

    @Column(length = 2000)
    private String clientSettings;

    @Column(length = 2000)
    private String tokenSettings;

    private boolean requireProofKey;
}
