package io.getgroovd.authserver.enums;

/**
 * Enumération des rôles disponibles dans l'application.
 *
 * <p>En Spring Security, un rôle est une authority préfixée par {@code ROLE_}.
 * Ce préfixe est la convention Spring — il permet d'utiliser {@code hasRole("USER")}
 * dans les règles de sécurité, ce qui vérifie en réalité la présence de {@code ROLE_USER}.</p>
 *
 * <p><strong>Comment les rôles sont utilisés :</strong></p>
 * <ol>
 *   <li>Ils sont stockés en base de données dans la table {@code roles} via {@link io.getgroovd.authserver.io.entity.RoleEntity}</li>
 *   <li>Ils sont initialisés au démarrage par {@link io.getgroovd.authserver.bootstrap.Initialization}</li>
 *   <li>Ils sont assignés aux utilisateurs via la relation {@code user_roles}</li>
 *   <li>Spring Security les lit via {@link io.getgroovd.authserver.io.entity.RoleEntity#getAuthority()}</li>
 * </ol>
 */
public enum RoleName {

    /**
     * Rôle utilisateur standard.
     * Accordé par défaut à tout nouvel utilisateur enregistré.
     */
    ROLE_USER,

    /**
     * Rôle administrateur.
     * Accordé aux utilisateurs ayant des droits de gestion de l'application.
     */
    ROLE_ADMIN
}
