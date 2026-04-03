package io.getgroovd.authserver.io.entity;

import io.getgroovd.authserver.enums.RoleName;
import jakarta.persistence.*;
import lombok.*;
import org.jspecify.annotations.Nullable;
import org.springframework.security.core.GrantedAuthority;


/**
 * Entité JPA représentant un rôle de sécurité en base de données.
 *
 * <p><strong>C'est quoi une GrantedAuthority ?</strong><br>
 * En Spring Security, une {@link GrantedAuthority} est une permission accordée à un utilisateur.
 * En implémentant cette interface, {@code RoleEntity} peut être retournée directement
 * par {@link UserEntity#getAuthorities()} sans conversion supplémentaire — Spring Security
 * comprend nativement cet objet.</p>
 *
 * <p><strong>Structure en base de données :</strong></p>
 * <pre>
 * Table: roles
 * ┌────┬────────────┐
 * │ id │ role       │
 * ├────┼────────────┤
 * │  1 │ ROLE_ADMIN │
 * │  2 │ ROLE_USER  │
 * └────┴────────────┘
 * </pre>
 *
 * <p>Les rôles sont initialisés automatiquement au démarrage par
 * {@link io.getgroovd.authserver.bootstrap.Initialization}.</p>
 *
 * @see RoleName
 * @see UserEntity
 */
@Builder
@Entity
@Table(name = "roles")
@Getter @Setter
@AllArgsConstructor @NoArgsConstructor
public class RoleEntity implements GrantedAuthority {

    /**
     * Identifiant technique auto-généré par la base de données.
     * Utilise la stratégie {@code IDENTITY} (auto-increment MySQL).
     */
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * La valeur du rôle, stockée en base sous forme de String (ex: "ROLE_USER").
     *
     * <p>{@code EnumType.STRING} indique à JPA de stocker le nom de l'enum
     * (ex: {@code "ROLE_USER"}) plutôt que son index ordinal ({@code 0}, {@code 1}...).
     * C'est fortement recommandé : si l'ordre des valeurs de l'enum change, les données
     * en base restent cohérentes.</p>
     */
    @Enumerated(EnumType.STRING)
    private RoleName role;

    /**
     * Retourne la valeur de l'authority telle qu'elle sera lue par Spring Security.
     *
     * <p>Spring Security appelle cette méthode pour récupérer la chaîne représentant
     * le rôle (ex: {@code "ROLE_USER"}). C'est cette valeur qui est utilisée dans
     * les règles d'accès : {@code hasRole("USER")} vérifie la présence de {@code "ROLE_USER"},
     * et {@code hasAuthority("ROLE_USER")} vérifie la valeur exacte.</p>
     *
     * @return le nom du rôle sous forme de String, ou {@code null} si le rôle n'est pas défini
     */
    @Override
    public @Nullable String getAuthority() {
        return role.name();
    }
}
