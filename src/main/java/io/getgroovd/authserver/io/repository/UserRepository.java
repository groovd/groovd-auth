package io.getgroovd.authserver.io.repository;

import io.getgroovd.authserver.io.entity.UserEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

/**
 * Repository Spring Data JPA pour la gestion des utilisateurs en base de données.
 *
 * <p><strong>C'est quoi un Repository Spring Data ?</strong><br>
 * En héritant de {@link JpaRepository}, cette interface obtient gratuitement toutes
 * les opérations CRUD standard (save, findById, findAll, delete...) sans écrire
 * une seule ligne de SQL. Spring Data génère l'implémentation automatiquement
 * au démarrage de l'application.</p>
 *
 * <p>{@code JpaRepository<UserEntity, Long>} signifie :</p>
 * <ul>
 *   <li>{@code UserEntity} : le type de l'entité gérée</li>
 *   <li>{@code Long} : le type de la clé primaire</li>
 * </ul>
 */
@Repository
public interface UserRepository extends JpaRepository<UserEntity, Long> {

    /**
     * Recherche un utilisateur par son nom d'utilisateur.
     *
     * <p><strong>Comment Spring Data génère cette requête :</strong><br>
     * Le nom de la méthode {@code findByUsername} est interprété par Spring Data
     * qui génère automatiquement le SQL : {@code SELECT * FROM users WHERE username = ?}</p>
     *
     * <p>Cette méthode est appelée par
     * {@link io.getgroovd.authserver.service.UserDetailsServiceImpl#loadUserByUsername}
     * lors de chaque tentative d'authentification.</p>
     *
     * @param username le nom d'utilisateur à rechercher
     * @return un {@link Optional} contenant l'utilisateur s'il existe, vide sinon
     */
    Optional<UserEntity> findByUsername(String username);
}
