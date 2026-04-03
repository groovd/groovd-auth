package io.getgroovd.authserver.configs;

import io.getgroovd.authserver.entities.users.AuthorityEntity;
import io.getgroovd.authserver.entities.users.RoleEntity;
import io.getgroovd.authserver.entities.users.UserEntity;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.HashSet;

/**
 * Adaptateur entre {@link UserEntity} et l'interface {@link UserDetails} de Spring Security.
 *
 * <p>Construit la collection de {@link GrantedAuthority} en deux passes :
 * <ol>
 *   <li>Itère les {@link RoleEntity} de l'utilisateur
 *       et ajoute leur nom (ex : {@code ROLE_ADMIN}) comme authority.</li>
 *   <li>Pour chaque rôle, collecte les
 *       {@link AuthorityEntity} associées
 *       et les ajoute également (permissions fines).</li>
 * </ol>
 *
 * <p>Ces authorities sont ensuite injectées dans le JWT via le
 * {@link SecurityConfig#tokenCustomizer()} sous le claim
 * {@code roles}.
 */
@RequiredArgsConstructor
public class UserPrincipal implements UserDetails {
    private final UserEntity userEntity;

    /**
     * Construit les authorities Spring Security depuis les rôles et permissions de l'utilisateur.
     *
     * @return collection des authorities (rôles + permissions fines), vide si l'utilisateur
     *         n'a aucun rôle
     */
    @Override
    @NonNull
    public Collection<? extends GrantedAuthority> getAuthorities() {
        Collection<GrantedAuthority> authorities = new HashSet<>();
        Collection<AuthorityEntity> authorityEntities = new HashSet<>();

        // Get user Roles
        Collection<RoleEntity> roles = userEntity.getRoles();

        if(roles == null) return authorities;

        roles.forEach((role) -> {
            authorities.add(new SimpleGrantedAuthority(role.getName().name()));
            authorityEntities.addAll(role.getAuthorities());
        });

        authorityEntities.forEach((authorityEntity) ->
                authorities.add(new SimpleGrantedAuthority(authorityEntity.getName())));

        return authorities;
    }

    @Override
    public String getPassword() {
        return userEntity.getPassword();
    }

    @Override
    @NonNull
    public String getUsername() {
        return userEntity.getUsername();
    }

    @Override
    public boolean isAccountNonExpired() {
        return !userEntity.isAccountExpired();
    }

    @Override
    public boolean isAccountNonLocked() {
        return !userEntity.isAccountLocked();
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return !userEntity.isCredentialsExpired();
    }

    @Override
    public boolean isEnabled() {
        return !userEntity.isDisabled();
    }
}
