package io.getgroovd.authserver.configs;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

/**
 * Constantes de configuration du serveur d'autorisation OAuth2.
 *
 * <p>Cet enum centralise toutes les valeurs de configuration utilisées dans
 * {@link SecurityConfig}. L'avantage d'un enum par rapport à des constantes
 * {@code static final String} dispersées dans le code est de regrouper les valeurs
 * avec leur description en un seul endroit, évitant les "magic strings".</p>
 *
 * <p><strong>Attention — usage temporaire :</strong><br>
 * Ces valeurs sont codées en dur pour faciliter les tests locaux. En production,
 * elles devront être externalisées dans {@code application.yaml} (ou un vault)
 * et injectées via {@code @Value} ou {@code @ConfigurationProperties}.</p>
 *
 * <p>Chaque constante possède :</p>
 * <ul>
 *   <li>{@code value} : la valeur utilisée dans le code</li>
 *   <li>{@code description} : l'explication de l'usage</li>
 * </ul>
 */
@Getter
@RequiredArgsConstructor
public enum AuthenticationEnums {

    /**
     * Chemin de la page de login HTML.
     *
     * <p>Quand un utilisateur non connecté tente d'accéder à un endpoint OAuth2
     * depuis un navigateur, Spring Security le redirige vers cette URL.
     * La page de login est générée automatiquement par Spring Security.</p>
     */
    LOGIN_FORM_URL("/login", "Login form path"),

    /**
     * Nom d'utilisateur du compte de test.
     *
     * <p>Utilisé pour créer un utilisateur en mémoire via {@link SecurityConfig#userDetailsService()}.
     * À remplacer par une vraie base d'utilisateurs en production.</p>
     */
    USER_NAME("user", "Default user name for testing purposes"),

    /**
     * Mot de passe du compte de test (en clair).
     *
     * <p>Stocké sans hashage grâce au préfixe {@code {noop}} appliqué dans
     * {@link SecurityConfig#userDetailsService()}. En production, utiliser
     * BCrypt ({@code {bcrypt}}) ou Argon2.</p>
     */
    USER_PASSWORD("password", "Default user password for testing purposes"),

    /**
     * Rôle accordé à l'utilisateur de test.
     *
     * <p>En Spring Security, les rôles sont des authorities préfixées par {@code ROLE_}.
     * Ce rôle est utilisé pour les vérifications d'accès ({@code hasRole("USER")}).</p>
     */
    USER_ROLE("ROLE_USER", "Default user role for testing purposes"),

    /**
     * Identifiant public du client OAuth2.
     *
     * <p>C'est la valeur envoyée dans le paramètre {@code client_id} de toutes les
     * requêtes OAuth2 (authorize, token). Elle identifie publiquement l'application
     * cliente auprès du serveur d'autorisation.</p>
     */
    OIDC_CLIENT_ID("oidc-client", "OIDC client id"),

    /**
     * Secret du client OAuth2.
     *
     * <p>Le préfixe {@code {noop}} indique à Spring Security que ce mot de passe
     * n'est pas hashé et doit être comparé en clair. Uniquement acceptable pour
     * les tests. En production, utiliser un secret long et aléatoire hashé en BCrypt.</p>
     *
     * <p>Ce secret est envoyé dans le header {@code Authorization: Basic} lors de
     * l'échange du code d'autorisation contre les tokens.</p>
     */
    OIDC_CLIENT_SECRET("{noop}secret", "OIDC client secret"),

    /**
     * URI de redirection après autorisation (redirect_uri).
     *
     * <p>Après que l'utilisateur a accordé son consentement, le serveur d'autorisation
     * redirige le navigateur vers cette URL avec le code d'autorisation en paramètre.
     * Cette valeur doit correspondre <strong>exactement</strong> (caractère par caractère)
     * à celle envoyée par le client dans sa requête d'autorisation.</p>
     *
     * <p>Ici configurée pour pointer vers oauthdebugger.com, outil de test OAuth2.</p>
     */
    REDIRECT_URI("https://oauthdebugger.com/debug", "Redirect uri"),

    /**
     * URI de redirection après déconnexion (post_logout_redirect_uri).
     *
     * <p>Après une déconnexion via l'endpoint {@code /connect/logout} (OIDC),
     * le serveur redirige l'utilisateur vers cette URL.</p>
     */
    LOGOUT_REDIRECT_URI("http://127.0.0.1:9000/logout", "Logout redirect uri"),

    /**
     * URL de base du serveur d'autorisation (issuer).
     *
     * <p>L'issuer est l'identifiant unique de ce serveur. Il est inclus dans le claim
     * {@code iss} de chaque token JWT. Les Resource Servers vérifient ce claim pour
     * s'assurer que le token a bien été émis par ce serveur et non par un serveur malveillant.</p>
     *
     * <p>Cette URL sert aussi de base pour construire automatiquement les endpoints OAuth2 :
     * {@code {issuer}/oauth2/authorize}, {@code {issuer}/oauth2/token}, etc.</p>
     */
    ISSUER_URI("http://127.0.0.1:9000", "Issuer uri"),

    /**
     * Nom de l'algorithme de cryptographie asymétrique utilisé pour les clés de signature.
     *
     * <p>RSA (Rivest–Shamir–Adleman) est l'algorithme standard pour la signature de tokens JWT.
     * Combiné avec SHA-256, il donne l'algorithme {@code RS256} visible dans le header des JWT.</p>
     */
    RSA("RSA", "RSA algorithm");


    private final String value;
    private final String description;
}
