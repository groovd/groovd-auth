package io.getgroovd.authserver.io.repository;

import io.getgroovd.authserver.enums.RoleName;
import io.getgroovd.authserver.io.entity.RoleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Repository Spring Data JPA pour la gestion des rôles en base de données.
 *
 * <p>Fournit les opérations CRUD standard sur la table {@code roles}
 * ainsi qu'une méthode de recherche par valeur d'enum {@link RoleName}.</p>
 *
 * @see RoleEntity
 * @see RoleName
 */
public interface RoleRepository extends JpaRepository<RoleEntity, Long> {

    /**
     * Recherche un rôle par son nom d'enum.
     *
     * <p>Spring Data génère automatiquement le SQL :
     * {@code SELECT * FROM roles WHERE role = ?} avec la valeur String de l'enum
     * (ex: {@code "ROLE_USER"}) grâce à {@code @Enumerated(EnumType.STRING)}
     * sur le champ {@code role} de {@link RoleEntity}.</p>
     *
     * <p>Utilisée par :</p>
     * <ul>
     *   <li>{@link io.getgroovd.authserver.bootstrap.Initialization} pour vérifier
     *       si les rôles existent avant de les créer</li>
     *   <li>{@link io.getgroovd.authserver.service.UserDetailsServiceImpl#createUser}
     *       pour assigner les bons rôles à un nouvel utilisateur</li>
     * </ul>
     *
     * @param name le nom du rôle à rechercher
     * @return un {@link Optional} contenant le rôle s'il existe, vide sinon
     */
    Optional<RoleEntity> findByRole(RoleName name);
}
