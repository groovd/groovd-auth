package io.getgroovd.authserver.bootstrap;

import io.getgroovd.authserver.entities.clients.ClientEntity;
import io.getgroovd.authserver.entities.users.RoleEntity;
import io.getgroovd.authserver.entities.users.UserEntity;
import io.getgroovd.authserver.repositories.ClientRepository;
import io.getgroovd.authserver.repositories.RoleRepository;
import io.getgroovd.authserver.repositories.UserRepository;
import io.getgroovd.authserver.shared.dto.users.RoleDto;
import io.getgroovd.authserver.shared.enums.OAuthClientAuthMethod;
import io.getgroovd.authserver.shared.enums.OAuthGrantType;
import io.getgroovd.authserver.shared.enums.OAuthScope;
import io.getgroovd.authserver.shared.enums.OidcClientDefault;
import io.getgroovd.authserver.shared.enums.RoleName;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.modelmapper.ModelMapper;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Set;

/**
 * Initialisation des données de démonstration au démarrage de l'application.
 *
 * <p>Implémente {@link CommandLineRunner} pour s'exécuter après le démarrage complet
 * du contexte Spring. Provisionne en base :
 * <ul>
 *   <li>Le client OAuth2 {@code oidc-client} si absent ({@link OidcClientDefault}).</li>
 *   <li>Les rôles {@code ROLE_ADMIN} et {@code ROLE_USER} (seulement si absents).</li>
 *   <li>Trois utilisateurs de test : {@code user@mail.com}, {@code admin@mail.com},
 *       {@code any@mail.com} (les deux rôles).</li>
 * </ul>
 *
 * <p><strong>Usage :</strong> données de développement uniquement. À supprimer ou
 * conditionner par profil ({@code @Profile("dev")}) avant mise en production.
 */
@Component
@RequiredArgsConstructor
public class ConfigureDataSample implements CommandLineRunner {
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final ClientRepository clientRepository;
    private final PasswordEncoder passwordEncoder;
    private final ModelMapper modelMapper;

    /**
     * Exécute le provisionnement des données au démarrage.
     * <p>Le client {@code oidc-client} est créé uniquement s'il n'existe pas encore
     * ({@link OidcClientDefault#CLIENT_ID}). Les rôles et utilisateurs ne sont créés
     * qu'une seule fois ({@code roleRepository.count() == 0}).
     *
     * @param args arguments de ligne de commande (ignorés)
     */
    @Transactional
    @Override
    public void run(String @NonNull ... args) {
        if (clientRepository.findByClientId(OidcClientDefault.CLIENT_ID.getValue()).isEmpty()) {
            clientRepository.save(setClientEntity());
        }

        if(roleRepository.count() == 0) {
            RoleEntity adminRole = modelMapper.map(
                    RoleDto.builder().name(RoleName.ROLE_ADMIN).build(),
                    RoleEntity.class);

            RoleEntity userRole = modelMapper.map(
                    RoleDto.builder().name(RoleName.ROLE_USER).build(),
                    RoleEntity.class);
            roleRepository.save(adminRole);
            roleRepository.save(userRole);

            UserEntity user = new UserEntity();
            user.setUsername("user@mail.com");
            user.setPassword(passwordEncoder.encode("password"));
            user.setRoles(List.of(userRole));
            userRepository.save(user);

            UserEntity admin = new UserEntity();
            admin.setUsername("admin@mail.com");
            admin.setPassword(passwordEncoder.encode("password"));
            admin.setRoles(List.of(adminRole));
            userRepository.save(admin);

            UserEntity any = new UserEntity();
            any.setUsername("any@mail.com");
            any.setPassword(passwordEncoder.encode("password"));
            any.setRoles(List.of(userRole, adminRole));
            userRepository.save(any);
        }

    }

    /**
     * Construit l'entité client OAuth2 {@code oidc-client} avec PKCE requis.
     * <p>Scopes : {@code openid}, {@code profile}, {@code email}.
     * Grant types : {@code authorization_code}, {@code refresh_token}, {@code client_credentials}.
     * Redirect URI vers {@code oauthdebugger.com} pour les tests Postman/navigateur.
     *
     * @return l'entité client prête à être persistée
     */
    private ClientEntity setClientEntity() {
        ClientEntity clientEntity = new ClientEntity();
        clientEntity.setClientId(OidcClientDefault.CLIENT_ID.getValue());
        clientEntity.setClientSecret(passwordEncoder.encode(OidcClientDefault.CLIENT_SECRET.getValue()));
        clientEntity.setClientAuthenticationMethods(
                Set.of(OAuthClientAuthMethod.CLIENT_SECRET_BASIC.getValue()));
        clientEntity.setAuthorizationGrantTypes(Set.of(
                OAuthGrantType.AUTHORIZATION_CODE.getValue(),
                OAuthGrantType.REFRESH_TOKEN.getValue(),
                OAuthGrantType.CLIENT_CREDENTIALS.getValue()));
        clientEntity.setScopes(Set.of(
                OAuthScope.OPENID.getValue(),
                OAuthScope.PROFILE.getValue(),
                OAuthScope.EMAIL.getValue()));
        clientEntity.setRequireProofKey(Boolean.TRUE);
        clientEntity.setRedirectUris(Set.of(OidcClientDefault.REDIRECT_URI.getValue()));
        return clientEntity;
    }
}
