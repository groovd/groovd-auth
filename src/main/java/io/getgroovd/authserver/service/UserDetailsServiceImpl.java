package io.getgroovd.authserver.service;

import io.getgroovd.authserver.domain.MessageResponse;
import io.getgroovd.authserver.domain.UserCreateRequest;
import io.getgroovd.authserver.enums.RoleName;
import io.getgroovd.authserver.io.entity.RoleEntity;
import io.getgroovd.authserver.io.entity.UserEntity;
import io.getgroovd.authserver.io.repository.RoleRepository;
import io.getgroovd.authserver.io.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.HashSet;
import java.util.Set;

/**
 * Implémentation du service de gestion des utilisateurs.
 *
 * <p>Cette classe a deux responsabilités :</p>
 * <ol>
 *   <li><strong>Création d'utilisateurs</strong> : reçoit les données du contrôleur,
 *       hash le mot de passe, assigne les rôles, et persiste en base.</li>
 *   <li><strong>Chargement pour l'authentification</strong> : appelée automatiquement
 *       par Spring Security lors de chaque tentative de login via
 *       {@link #loadUserByUsername(String)}.</li>
 * </ol>
 *
 * <p><strong>Flux d'authentification avec Spring Security :</strong></p>
 * <pre>
 * Utilisateur saisit login/mdp
 *         │
 *         ▼
 * Spring Security appelle loadUserByUsername("alice")
 *         │
 *         ▼
 * UserRepository.findByUsername("alice") → UserEntity
 *         │
 *         ▼
 * Spring Security compare mdp saisi avec UserEntity.getPassword() (BCrypt)
 *         │
 *         ▼
 * Authentification OK → session créée
 * </pre>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class UserDetailsServiceImpl implements AppUserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;

    /**
     * Encodeur BCrypt injecté depuis {@link io.getgroovd.authserver.configs.AppBeanConfig}.
     * Utilisé pour hasher les mots de passe avant stockage en base.
     */
    private final PasswordEncoder passwordEncoder;

    /**
     * Crée un nouvel utilisateur en base de données.
     *
     * <p><strong>Étapes de la création :</strong></p>
     * <ol>
     *   <li>Crée une nouvelle instance {@link UserEntity}</li>
     *   <li>Hash le mot de passe avec BCrypt avant de le stocker</li>
     *   <li>Pour chaque rôle demandé, charge le {@link RoleEntity} correspondant
     *       depuis la base (les rôles doivent exister, créés par {@link io.getgroovd.authserver.bootstrap.Initialization})</li>
     *   <li>Assigne les rôles et les flags de statut du compte</li>
     *   <li>Persiste l'utilisateur en base via {@link UserRepository#save}</li>
     * </ol>
     *
     * @param userCreateRequest les données du nouvel utilisateur
     * @return un message de confirmation
     * @throws IllegalArgumentException si un rôle demandé n'existe pas en base
     */
    @Override
    public MessageResponse createUser(UserCreateRequest userCreateRequest) {
        UserEntity userEntity = new UserEntity();
        userEntity.setUsername(userCreateRequest.username());
        userEntity.setPassword(passwordEncoder.encode(userCreateRequest.password()));
        Set<RoleEntity> roles = new HashSet<>();
        userCreateRequest.roles().forEach(role -> {
            RoleEntity roleEntity = roleRepository.findByRole(RoleName.valueOf(role))
                    .orElseThrow(() -> new IllegalArgumentException("Invalid role: " + role));
            roles.add(roleEntity);
        });
        userEntity.setRoles(roles);
        userEntity.setExpired(false);
        userEntity.setLocked(false);
        userEntity.setCredentialsExpired(false);
        userEntity.setDisabled(false);

        userRepository.save(userEntity);
        return new MessageResponse("User created successfully.");
    }

    /**
     * Charge un utilisateur par son nom d'utilisateur pour l'authentification.
     *
     * <p>Cette méthode est appelée <strong>automatiquement</strong> par Spring Security
     * lors de chaque tentative de connexion. Elle ne doit pas être appelée manuellement
     * dans le code applicatif.</p>
     *
     * <p>Spring Security utilise le {@link UserDetails} retourné pour :
     * <ul>
     *   <li>Vérifier le mot de passe (via {@link PasswordEncoder#matches})</li>
     *   <li>Vérifier l'état du compte ({@code isEnabled}, {@code isAccountNonLocked}...)</li>
     *   <li>Construire le contexte de sécurité avec les authorities de l'utilisateur</li>
     * </ul>
     *
     * @param username le nom d'utilisateur saisi lors de la connexion
     * @return le {@link UserDetails} correspondant (ici un {@link UserEntity})
     * @throws UsernameNotFoundException si aucun utilisateur n'existe avec ce username
     */
    @Override
    public @NonNull UserDetails loadUserByUsername(
            @NonNull String username) throws UsernameNotFoundException {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with username: " + username));
    }
}
