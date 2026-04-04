package io.getgroovd.authserver.configs;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.getgroovd.authserver.federation.FederatedIdentityConfigurer;
import io.getgroovd.authserver.federation.UserRepositoryOAuth2UserHandler;
import io.getgroovd.authserver.repositories.GoogleUserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.logout.SimpleUrlLogoutSuccessHandler;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Configuration de sécurité principale du serveur d'autorisation.
 *
 * <p>Définit deux filter chains distincts, ordonnés par priorité :
 * <ol>
 *   <li><strong>Order 1 — {@code authorizationServerSecurityFilterChain}</strong> : gère
 *       les Protocol Endpoints OAuth2/OIDC (token, introspection, jwks, userinfo…).</li>
 *   <li><strong>Order 2 — {@code defaultWebSecurityFilterChain}</strong> : gère
 *       l'authentification des utilisateurs via form-login et OAuth2 Login (fédération
 *       Google, Facebook).</li>
 * </ol>
 *
 * <p>La fédération d'identité est configurée via {@link FederatedIdentityConfigurer},
 * qui orchestre la redirection vers le fournisseur externe, la gestion du callback OAuth2,
 * et le provisionnement JIT de l'utilisateur en base lors de sa première connexion via
 * {@link UserRepositoryOAuth2UserHandler}.
 *
 * <p>Les tokens JWT incluent des claims personnalisés ({@code roles}, {@code username},
 * {@code token_type}) ajoutés par le bean {@link #tokenCustomizer()}.
 */
@Slf4j
@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {
    private final GoogleUserRepository googleUserRepository;

    /**
     * 1. A Spring Security filter chain for the Protocol Endpoints.
     * @param http httpSecurity
     * @return a security filter chain
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http) {
        log.info("# authorizationServerSecurityFilterChain() bean called");
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
                new OAuth2AuthorizationServerConfigurer();
        return http
                .securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .with(authorizationServerConfigurer, (authorizationServer) ->
                        authorizationServer.oidc(Customizer.withDefaults()))	// Enable OpenID Connect 1.0
                .authorizeHttpRequests((authorize) ->
                        authorize.anyRequest().authenticated())
                // Redirect to the login page when not authenticated from the authorization endpoint
                .exceptionHandling((exceptions) -> exceptions
                        .defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint("/login"),
                                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
                // Accept access tokens for User Info and/or Client Registration
                .oauth2ResourceServer((resourceServer) ->
                        resourceServer.jwt(Customizer.withDefaults()))
                .build();
    }

    /**
     * 2. A Spring Security filter chain for authentication.
     * @param http httpSecurity
     * @return a security filter chain
     */
    @Bean
    @Order(2)
    public SecurityFilterChain defaultWebSecurityFilterChain(HttpSecurity http) {
        log.info("# defaultWebSecurityFilterChain() bean called");
        FederatedIdentityConfigurer federatedIdentityConfigurer = new FederatedIdentityConfigurer();
        return http
                .authorizeHttpRequests((authorize) -> authorize
                        .requestMatchers("/login", "/logout").permitAll()
                        .requestMatchers(HttpMethod.POST, "/auth").permitAll()
                        .requestMatchers(HttpMethod.POST, "/clients").permitAll()
                        .requestMatchers("/assets/**", "/webjars/**").permitAll()
                        .anyRequest().authenticated())
                // Form login handles the redirect to the login page from the authorization server filter chain
                .csrf(csrfConfigurer ->
                        csrfConfigurer.ignoringRequestMatchers("/auth", "/clients"))
                .formLogin(formLogin -> formLogin
                        .loginPage("/login"))
                .oauth2Login(oauth2Login -> oauth2Login
                        .loginPage("/login"))
                .logout(logout -> {
                    SimpleUrlLogoutSuccessHandler logoutSuccessHandler = new SimpleUrlLogoutSuccessHandler();
                    logoutSuccessHandler.setDefaultTargetUrl("/login?logout");
                    logout
                            .logoutUrl("/logout")
                            .logoutSuccessHandler(logoutSuccessHandler)
                            .deleteCookies("JSESSIONID")
                            .invalidateHttpSession(true)
                            .clearAuthentication(true);
                })
                .with(
                        federatedIdentityConfigurer,
                        configurer -> configurer
                                .oauth2UserHandler(new UserRepositoryOAuth2UserHandler(googleUserRepository))
                                .loginPageUrl("/login"))
                .build();
    }

    /**
     * We want to define JWT with custom claims
     * @return OAuth2TokenCustomizer
     */
    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer(){
        return context -> {
            Authentication principalUser = context.getPrincipal();
            // we intercept principal and read tokens: idToken & accessToken
            if(context.getTokenType().getValue().equals("id_token")) {
                context.getClaims().claim("token_type", "id token");
            }
            if(context.getTokenType().getValue().equals("access_token")) {
                context.getClaims().claim("token_type", "access token");
                // TODO: improve to get also role + authorities
                Set<String> roles = principalUser.getAuthorities()
                        .stream()
                        .map(GrantedAuthority::getAuthority)
                        .collect(Collectors.toSet());
                context.getClaims()
                        .claim("roles", roles)
                        .claim("username", principalUser.getName());
            }
        };
    }

    /**
     * 5. An instance of com.nimbusds.jose.jwk.source.JWKSource for signing access tokens.
     * @return JWKSource
     */
    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        log.info("Configuring JWKSource");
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
     * 6. An instance of java.security.KeyPair with keys generated on startup used to create the JWKSource above.
     * @return KeyPair
     */
    private static KeyPair generateRsaKey() {
        log.info("Configuring generateRsaKey");
        KeyPair keyPair;
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            keyPair = keyPairGenerator.generateKeyPair();
        }
        catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
        return keyPair;
    }

    /**
     * 7. An instance of JwtDecoder for decoding signed access tokens.
     * @param jwkSource JWKSource
     * @return JwtDecoder
     */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        log.info("Configuring JwtDecoder");
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    /**
     * 8. An instance of AuthorizationServerSettings to configure Spring Authorization Server.
     * @return AuthorizationServerSettings
     */
    @Value("${auth.issuer-uri}")
    private String issuerUri;

    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        log.info("Configuring authorizationServerSettings");
        return AuthorizationServerSettings.builder()
                .issuer(issuerUri)
                .build();
    }

    /**
     * Registre des sessions actives.
     * <p>Permet de suivre les sessions Spring Security en cours. Utile pour l'invalidation
     * de session lors du logout ou pour limiter le nombre de sessions simultanées par
     * utilisateur. Nécessite {@link #httpSessionEventPublisher()} pour rester synchronisé.
     *
     * @return registre de sessions en mémoire
     */
    @Bean
    public SessionRegistry sessionRegistry() {
        return new SessionRegistryImpl();
    }

    /**
     * Publisher d'événements de session HTTP.
     * <p>Notifie Spring Security des créations et destructions de sessions HTTP,
     * permettant à {@link #sessionRegistry()} de maintenir un état cohérent avec
     * le conteneur de servlets.
     *
     * @return publisher à enregistrer en tant que listener de contexte Spring
     */
    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    /**
     * Service de stockage des autorisations OAuth2 en mémoire.
     * <p>Conserve les autorisations en cours (codes d'autorisation, access tokens, refresh
     * tokens) en mémoire JVM. À remplacer par une implémentation JDBC en production
     * pour survivre aux redémarrages du serveur.
     *
     * @return service d'autorisation en mémoire
     */
    @Bean
    public OAuth2AuthorizationService authorizationService() {
        return new InMemoryOAuth2AuthorizationService();
    }

    /**
     * Service de stockage des consentements OAuth2 en mémoire.
     * <p>Conserve les consentements utilisateur (scopes accordés par client) en mémoire
     * JVM. À remplacer par une implémentation persistante en production.
     *
     * @return service de consentement en mémoire
     */
    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService() {
        return new InMemoryOAuth2AuthorizationConsentService();
    }
}