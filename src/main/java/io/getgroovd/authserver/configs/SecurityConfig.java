package io.getgroovd.authserver.configs;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;


/**
 * Configuration principale de la sécurité OAuth2 / OpenID Connect.
 *
 * <p>Cette classe définit les deux éléments fondamentaux d'un serveur d'autorisation OAuth2 :</p>
 * <ul>
 *   <li>Les <strong>filter chains</strong> : des chaînes de filtres HTTP qui interceptent
 *       les requêtes et vérifient les droits d'accès avant de les laisser passer.</li>
 *   <li>Les <strong>beans de configuration</strong> : les composants nécessaires au
 *       fonctionnement du serveur (gestion des clients, des tokens, des clés de signature...).</li>
 * </ul>
 *
 * <p><strong>Pourquoi deux filter chains ?</strong><br>
 * En OAuth2, il faut séparer deux responsabilités :</p>
 * <ol>
 *   <li>Les endpoints OAuth2 (/oauth2/authorize, /oauth2/token...) — gérés par {@link #authorizationServerSecurityFilterChain}</li>
 *   <li>Tout le reste (pages HTML, login form...) — géré par {@link #defaultSecurityFilterChain}</li>
 * </ol>
 *
 * <p><strong>Note importante (Spring Boot 4 / Spring Security 7) :</strong><br>
 * La classe {@link OAuth2AuthorizationServerConfigurer} a été intégrée directement dans
 * Spring Security. Elle s'instancie avec {@code new OAuth2AuthorizationServerConfigurer()}
 * au lieu de l'ancienne méthode statique {@code authorizationServer()} des versions précédentes.</p>
 *
 * @see <a href="https://docs.spring.io/spring-authorization-server/reference/getting-started.html">Spring Authorization Server - Getting Started</a>
 */
@Slf4j
@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {
    private final PasswordEncoder passwordEncoder;

    /**
     * Filter chain dédiée aux endpoints OAuth2 et OpenID Connect.
     *
     * <p><strong>C'est quoi une filter chain ?</strong><br>
     * Imagine une rangée de videurs à l'entrée d'une boîte de nuit. Chaque requête HTTP
     * doit passer devant tous les videurs dans l'ordre. Si un videur refuse, la requête
     * ne passe pas. Spring Security fonctionne exactement comme ça.</p>
     *
     * <p><strong>Ce que fait cette filter chain :</strong></p>
     * <ul>
     *   <li>{@code securityMatcher} : elle ne s'applique qu'aux URLs des endpoints OAuth2
     *       (/oauth2/authorize, /oauth2/token, /oauth2/jwks, /.well-known/openid-configuration...).
     *       Les autres URLs sont ignorées par cette chain.</li>
     *   <li>{@code with(authorizationServerConfigurer)} : active tous les mécanismes OAuth2
     *       (validation des clients, émission des tokens, vérification des codes...).</li>
     *   <li>{@code oidc(withDefaults())} : active OpenID Connect 1.0, ce qui ajoute
     *       le support de l'ID Token et de l'endpoint /userinfo.</li>
     *   <li>{@code anyRequest().authenticated()} : toute requête vers ces endpoints
     *       nécessite d'être authentifié.</li>
     *   <li>{@code exceptionHandling} : si un utilisateur non connecté tente d'accéder
     *       à /oauth2/authorize depuis un navigateur (HTML), il est redirigé vers /login
     *       au lieu de recevoir une erreur 401 brute.</li>
     * </ul>
     *
     * <p><strong>Ordre @Order(1) :</strong><br>
     * Spring évalue les filter chains dans l'ordre croissant. Cette chain est prioritaire
     * sur la chain par défaut (Order 2) pour les URLs OAuth2.</p>
     *
     * @param http le builder de configuration HTTP fourni par Spring Security
     * @return la filter chain configurée pour les endpoints OAuth2
     */
    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http) {

        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
                new OAuth2AuthorizationServerConfigurer();

        return http
                .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .with(authorizationServerConfigurer, (authorizationServer) ->
                        authorizationServer
                                .oidc(Customizer.withDefaults())	// Enable OpenID Connect 1.0
                )
                .authorizeHttpRequests((authorize) ->
                        authorize
                                .anyRequest().authenticated()
                )
                // Redirect to the login page when not authenticated from the
                // authorization endpoint
                .exceptionHandling((exceptions) -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint(AuthenticationEnums.LOGIN_FORM_URL.getValue()),
                                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)
                        )
                )
                .build();
    }

    /**
     * Filter chain par défaut pour toutes les autres URLs (hors endpoints OAuth2).
     *
     * <p><strong>Ce que fait cette filter chain :</strong></p>
     * <ul>
     *   <li>{@code anyRequest().authenticated()} : toute URL nécessite d'être connecté.</li>
     *   <li>{@code formLogin(withDefaults())} : active le formulaire de login HTML classique
     *       de Spring Security (page /login générée automatiquement avec champs username/password).
     *       C'est ce formulaire qui est affiché quand l'utilisateur arrive sur /oauth2/authorize
     *       sans être connecté.</li>
     * </ul>
     *
     * <p><strong>Ordre @Order(2) :</strong><br>
     * Cette chain s'applique à tout ce que la chain Order(1) ne capture pas.</p>
     *
     * @param http le builder de configuration HTTP fourni par Spring Security
     * @return la filter chain par défaut
     */
    @Bean
    @Order(2)
    public SecurityFilterChain defaultSecurityFilterChain(
            HttpSecurity http) {
        return http
                .authorizeHttpRequests((authorize) -> authorize
                        .requestMatchers(AuthenticationEnums.AUTH_REQUEST_PATH.getValue()).permitAll()
                        .anyRequest().authenticated()
                )
                .csrf((httpSecurityCsrfConfigurer -> httpSecurityCsrfConfigurer
                        .ignoringRequestMatchers(AuthenticationEnums.AUTH_REQUEST_PATH.getValue())))
                // Form login handles the redirect to the login page from the
                // authorization server filter chain
                .formLogin(Customizer.withDefaults())
                .build();
    }

    /**
     * Déclare le registre des clients OAuth2 autorisés à utiliser ce serveur.
     *
     * <p><strong>C'est quoi un client OAuth2 ?</strong><br>
     * En OAuth2, un "client" est une application (Angular, mobile, microservice...) qui
     * veut accéder à des ressources protégées au nom d'un utilisateur. Chaque client doit
     * être enregistré sur le serveur d'autorisation, avec ses permissions précises.</p>
     *
     * <p><strong>Détail de la configuration du client {@code oidc-client} :</strong></p>
     * <ul>
     *   <li>{@code withId} : identifiant interne unique du client dans la base du serveur
     *       (UUID aléatoire à chaque démarrage — à remplacer par un ID fixe en production).</li>
     *   <li>{@code clientId} : l'identifiant public du client, celui que l'application
     *       envoie dans ses requêtes OAuth2.</li>
     *   <li>{@code clientSecret} : le mot de passe du client. Le préfixe {@code {noop}}
     *       indique à Spring que le mot de passe n'est pas hashé (uniquement pour les tests).</li>
     *   <li>{@code CLIENT_SECRET_BASIC} : méthode d'authentification du client — il envoie
     *       ses credentials dans le header HTTP {@code Authorization: Basic base64(id:secret)}.</li>
     *   <li>{@code AUTHORIZATION_CODE} : le flow OAuth2 autorisé. C'est le flow principal
     *       avec redirection navigateur et échange de code (cf. chapitre 0).</li>
     *   <li>{@code REFRESH_TOKEN} : autorise le client à renouveler ses access tokens
     *       silencieusement sans redemander le mot de passe à l'utilisateur.</li>
     *   <li>{@code redirectUri} : l'URL exacte vers laquelle le serveur redirige après
     *       le consentement. Doit correspondre exactement à ce que le client envoie.</li>
     *   <li>{@code postLogoutRedirectUri} : l'URL vers laquelle rediriger après la déconnexion.</li>
     *   <li>{@code OidcScopes.OPENID} : scope obligatoire pour activer OpenID Connect.
     *       Sans ce scope, pas d'ID Token.</li>
     *   <li>{@code OidcScopes.PROFILE} : autorise l'accès au profil de l'utilisateur
     *       (nom, prénom, photo...).</li>
     * </ul>
     *
     * <p><strong>Attention — usage temporaire :</strong><br>
     * {@link InMemoryRegisteredClientRepository} stocke les clients en mémoire.
     * En production, il faudra utiliser {@code JdbcRegisteredClientRepository}
     * pour persister les clients en base de données.</p>
     *
     * @return un {@link RegisteredClientRepository} en mémoire avec le client de test
     */
    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        RegisteredClient oidcClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(AuthenticationEnums.OIDC_CLIENT_ID.getValue())
                .clientSecret(passwordEncoder.encode(AuthenticationEnums.OIDC_CLIENT_SECRET.getValue()))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(AuthenticationEnums.REDIRECT_URI.getValue())
                .postLogoutRedirectUri(AuthenticationEnums.LOGOUT_REDIRECT_URI.getValue())
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .clientSettings(clientSettings())
                .build();

        return new InMemoryRegisteredClientRepository(oidcClient);
    }

    /**
     * Personnalise le contenu des tokens JWT émis par le serveur d'autorisation.
     *
     * <p><strong>C'est quoi un TokenCustomizer ?</strong><br>
     * Par défaut, Spring Authorization Server émet des tokens JWT avec un contenu minimal
     * (sub, iss, exp, iat, scope...). Ce bean permet d'ajouter des claims personnalisés
     * en fonction du type de token émis.</p>
     *
     * <p><strong>Deux types de tokens sont personnalisés ici :</strong></p>
     *
     * <p><strong>1. ID Token</strong> ({@code id_token}) :<br>
     * Token d'identité OIDC consommé par le client pour connaître l'utilisateur connecté.
     * On y ajoute {@code token_type = "id_token"} pour identifier explicitement
     * le type côté client.</p>
     *
     * <p><strong>2. Access Token</strong> ({@code access_token}) :<br>
     * Token d'accès envoyé par le client à chaque appel API. On y ajoute :</p>
     * <ul>
     *   <li>{@code token_type} : identifiant du type de token</li>
     *   <li>{@code userName} : le username de l'utilisateur connecté</li>
     *   <li>{@code roles} : les rôles de l'utilisateur filtrés sur le préfixe {@code ROLE_}</li>
     * </ul>
     *
     * <p><strong>Pourquoi filtrer sur {@code ROLE_} ?</strong><br>
     * {@code authentication.getAuthorities()} retourne toutes les authorities de l'utilisateur,
     * y compris les authorities internes de Spring Security comme {@code FACTOR_PASSWORD}
     * (utilisée par le mécanisme 2FA). Ces authorities internes ne doivent pas être exposées
     * dans le token JWT consommé par les Resource Servers — elles n'ont de sens que
     * dans le contexte du serveur d'autorisation.</p>
     *
     * @return le customizer de tokens JWT
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer() {
        return tokenContext -> {
            Authentication authentication = tokenContext.getPrincipal();
            if(tokenContext.getTokenType().getValue().equals(AuthenticationEnums.ID_TOKEN.getValue())) {
                tokenContext.getClaims().claim(
                        AuthenticationEnums.TOKEN_TYPE.getValue(),
                        AuthenticationEnums.ID_TOKEN.getValue());
            }
            if(tokenContext.getTokenType().getValue().equals(AuthenticationEnums.ACCESS_TOKEN.getValue())) {
                tokenContext.getClaims().claim(
                        AuthenticationEnums.TOKEN_TYPE.getValue(),
                        AuthenticationEnums.ACCESS_TOKEN.getValue());

                Set<String> roles = authentication.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .filter(authority ->
                                authority != null && authority.startsWith(AuthenticationEnums.ROLE_PREFIX.getValue()))
                        .collect(Collectors.toSet());

                tokenContext.getClaims()
                        .claim("userName", authentication.getName())
                        .claim("roles", roles);
            }
        };
    }

    /**
     * Définit les paramètres de comportement du client OAuth2.
     *
     * <p><strong>{@code requireAuthorizationConsent(true)} :</strong><br>
     * Force l'affichage de la page de consentement à chaque autorisation. L'utilisateur
     * voit explicitement "L'application X veut accéder à : openid, profile" et doit
     * approuver. Si {@code false}, le consentement est accordé silencieusement si
     * l'utilisateur est déjà connecté.</p>
     *
     * <p><strong>{@code requireProofKey} (commenté) :</strong><br>
     * Active l'obligation de PKCE (Proof Key for Code Exchange). Quand activé, le client
     * doit fournir un {@code code_verifier} lors de l'échange du code contre les tokens.
     * Obligatoire pour les apps mobiles et SPA (cf. chapitre 0, section PKCE).</p>
     *
     * @return les paramètres du client
     */
    @Bean
    public ClientSettings clientSettings() {
        return ClientSettings.builder()
                .requireAuthorizationConsent(Boolean.TRUE)
                //.requireProofKey(Boolean.TRUE)
                .build();
    }


    /**
     * Fournit la source de clés JWK (JSON Web Key) utilisée pour signer les tokens JWT.
     *
     * <p><strong>Pourquoi des clés RSA ?</strong><br>
     * Les tokens JWT émis par ce serveur sont signés numériquement pour garantir qu'ils
     * n'ont pas été falsifiés. On utilise une paire de clés asymétriques RSA :</p>
     * <ul>
     *   <li><strong>Clé privée</strong> : connue uniquement du serveur d'autorisation.
     *       Elle sert à signer les tokens.</li>
     *   <li><strong>Clé publique</strong> : disponible publiquement à l'endpoint
     *       {@code /oauth2/jwks}. Toute application (Resource Server, client...)
     *       peut l'utiliser pour vérifier qu'un token est authentique.</li>
     * </ul>
     *
     * <p><strong>C'est quoi un JWKSet ?</strong><br>
     * Un JWKSet (JSON Web Key Set) est simplement un ensemble de clés publiques exposé
     * en JSON. Le Resource Server (ton API) appelle {@code /oauth2/jwks} au démarrage
     * pour récupérer cette clé et pouvoir valider les tokens sans appeler le serveur
     * d'autorisation à chaque requête.</p>
     *
     * <p><strong>Attention — usage temporaire :</strong><br>
     * Les clés sont générées à chaque démarrage du serveur. En production, il faut
     * utiliser des clés persistantes (stockées en base ou dans un vault), sinon tous
     * les tokens émis avant un redémarrage deviennent invalides.</p>
     *
     * @return une {@link JWKSource} contenant la clé RSA publique/privée
     */
    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        KeyPair keyPair = generateRsaKey();
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(UUID.randomUUID().toString())
                .build();
        JWKSet jwkSet = new JWKSet(rsaKey);
        return new ImmutableJWKSet<>(jwkSet);
    }


    /**
     * Génère une paire de clés RSA 2048 bits au démarrage de l'application.
     *
     * <p><strong>Pourquoi 2048 bits ?</strong><br>
     * C'est la taille minimale recommandée par les standards de sécurité actuels pour RSA.
     * Plus le nombre de bits est grand, plus la clé est difficile à casser, mais plus
     * la signature est lente. 2048 bits est le bon compromis sécurité/performance.</p>
     *
     * @return une paire de clés RSA (publique + privée)
     * @throws IllegalStateException si l'algorithme RSA n'est pas disponible dans la JVM
     *                               (ne devrait jamais arriver avec une JVM standard)
     */
    private static KeyPair generateRsaKey() {
        KeyPair keyPair;
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator
                    .getInstance(AuthenticationEnums.RSA.getValue());
            keyPairGenerator.initialize(2048);
            keyPair = keyPairGenerator.generateKeyPair();
        }
        catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
        return keyPair;
    }

    /**
     * Fournit le décodeur de tokens JWT utilisé par ce serveur pour valider ses propres tokens.
     *
     * <p><strong>Pourquoi le serveur d'autorisation a-t-il besoin de décoder ses propres tokens ?</strong><br>
     * Certains endpoints OIDC (comme {@code /userinfo}) nécessitent de valider le token
     * présenté par le client. Ce décodeur est aussi utilisé par les fonctionnalités OIDC
     * internes au serveur.</p>
     *
     * <p>{@link OAuth2AuthorizationServerConfiguration#jwtDecoder} est un utilitaire fourni
     * par Spring qui crée un décodeur JWT configuré pour utiliser les clés JWK de ce serveur.</p>
     *
     * @param jwkSource la source de clés JWK définie dans {@link #jwkSource()}
     * @return un {@link JwtDecoder} capable de valider les tokens signés par ce serveur
     */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    /**
     * Configure les paramètres globaux du serveur d'autorisation.
     *
     * <p><strong>C'est quoi l'issuer ?</strong><br>
     * L'issuer (émetteur) est l'identifiant unique de ce serveur d'autorisation. Il est
     * inclus dans chaque token JWT dans le claim {@code iss}. Le Resource Server vérifie
     * ce claim pour s'assurer que le token provient bien du bon serveur.</p>
     *
     * <p>L'issuer est aussi l'URL de base utilisée pour construire tous les endpoints
     * OAuth2. Par exemple avec {@code http://127.0.0.1:9000} :</p>
     * <ul>
     *   <li>{@code http://127.0.0.1:9000/oauth2/authorize}</li>
     *   <li>{@code http://127.0.0.1:9000/oauth2/token}</li>
     *   <li>{@code http://127.0.0.1:9000/oauth2/jwks}</li>
     *   <li>{@code http://127.0.0.1:9000/.well-known/openid-configuration}</li>
     * </ul>
     *
     * @return les paramètres du serveur d'autorisation avec l'issuer configuré
     */
    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer(AuthenticationEnums.ISSUER_URI.getValue())
                .build();
    }

}
