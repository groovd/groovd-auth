package io.getgroovd.authserver.io.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.List;
import java.util.Set;


/**
 * Entité JPA représentant un utilisateur en base de données.
 *
 * <p><strong>Pourquoi implémenter UserDetails ?</strong><br>
 * {@link UserDetails} est le contrat que Spring Security attend pour authentifier
 * un utilisateur. En l'implémentant directement sur l'entité JPA, on évite une couche
 * de conversion (pas besoin de mapper {@code UserEntity} vers un objet {@code User}
 * séparé). Spring Security reçoit directement l'entité et peut l'utiliser pour
 * vérifier le mot de passe, les rôles, et l'état du compte.</p>
 *
 * <p><strong>Structure en base de données :</strong></p>
 * <pre>
 * Table: users                         Table: user_roles (jointure)
 * ┌────┬──────────┬──────────────┬─────┐    ┌─────────┬─────────┐
 * │ id │ username │ password     │ ... │    │ user_id │ role_id │
 * ├────┼──────────┼──────────────┼─────┤    ├─────────┼─────────┤
 * │  1 │ alice    │ $2a$10$...   │ ... │    │       1 │       2 │
 * └────┴──────────┴──────────────┴─────┘    └─────────┴─────────┘
 * </pre>
 *
 * @see UserDetails
 * @see RoleEntity
 */
@Entity
@Table(name = "users")
@Getter @Setter
@AllArgsConstructor @NoArgsConstructor
public class UserEntity implements UserDetails {

    /**
     * Identifiant technique auto-généré par la base de données.
     */
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * Nom d'utilisateur unique. Utilisé comme identifiant à la connexion.
     * Retourné par {@link #getUsername()} et utilisé par Spring Security
     * pour chercher l'utilisateur dans {@link io.getgroovd.authserver.io.repository.UserRepository}.
     */
    private String username;

    /**
     * Mot de passe hashé en BCrypt (ex: {@code $2a$10$...}).
     * Ne jamais stocker un mot de passe en clair. Le hashage est effectué
     * dans {@link io.getgroovd.authserver.service.UserDetailsServiceImpl#createUser}.
     */
    private String password;

    /**
     * Indique si le compte a expiré. Un compte expiré ne peut pas s'authentifier.
     * Inversé dans {@link #isAccountNonExpired()} : {@code expired=false} → compte valide.
     */
    private boolean expired;

    /**
     * Indique si le compte est verrouillé (ex: trop de tentatives échouées).
     * Inversé dans {@link #isAccountNonLocked()} : {@code locked=false} → compte déverrouillé.
     */
    private boolean locked;

    /**
     * Indique si les credentials (mot de passe) ont expiré.
     * Utile pour forcer un changement de mot de passe périodique.
     * Inversé dans {@link #isCredentialsNonExpired()}.
     */
    private boolean credentialsExpired;

    /**
     * Indique si le compte est désactivé (banni, non vérifié...).
     * Inversé dans {@link #isEnabled()} : {@code disabled=false} → compte actif.
     */
    private boolean disabled;

    /**
     * Ensemble des rôles de cet utilisateur.
     *
     * <p>{@code FetchType.EAGER} signifie que les rôles sont chargés en même temps
     * que l'utilisateur (une seule requête SQL avec JOIN). C'est nécessaire car Spring
     * Security a besoin des authorities immédiatement lors de l'authentification.</p>
     *
     * <p>La table de jointure {@code user_roles} relie {@code users} et {@code roles}
     * via les colonnes {@code user_id} et {@code role_id}.</p>
     */
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id"))
    private Set<RoleEntity> roles;

    /**
     * Retourne les rôles de l'utilisateur sous forme d'authorities Spring Security.
     *
     * <p>Spring Security appelle cette méthode après l'authentification pour construire
     * le {@code SecurityContext} de l'utilisateur. Les rôles retournés ici ({@code ROLE_USER},
     * {@code ROLE_ADMIN}...) sont ensuite disponibles via
     * {@code authentication.getAuthorities()} dans toute la chaîne de sécurité,
     * notamment dans le {@code tokenCustomizer} pour les injecter dans le JWT.</p>
     *
     * <p>Retourne une liste vide si {@code roles} est {@code null} (utilisateur sans rôle
     * assigné), pour éviter une {@code NullPointerException}.</p>
     *
     * @return la collection des {@link RoleEntity} de l'utilisateur, ou une liste vide
     */
    @Override
    public @NonNull Collection<? extends GrantedAuthority> getAuthorities() {
        return roles == null ? List.of() : roles;
    }

    /**
     * {@code true} si le compte n'a pas expiré, {@code false} sinon.
     * Spring Security rejette l'authentification si cette méthode retourne {@code false}.
     */
    @Override
    public boolean isAccountNonExpired() {
        return !expired;
    }

    /**
     * {@code true} si le compte n'est pas verrouillé, {@code false} sinon.
     * Spring Security rejette l'authentification si cette méthode retourne {@code false}.
     */
    @Override
    public boolean isAccountNonLocked() {
        return !locked;
    }

    /**
     * {@code true} si le mot de passe n'a pas expiré, {@code false} sinon.
     * Spring Security rejette l'authentification si cette méthode retourne {@code false}.
     */
    @Override
    public boolean isCredentialsNonExpired() {
        return !credentialsExpired;
    }

    /**
     * {@code true} si le compte est actif, {@code false} s'il est désactivé.
     * Spring Security rejette l'authentification si cette méthode retourne {@code false}.
     */
    @Override
    public boolean isEnabled() {
        return !disabled;
    }
}
