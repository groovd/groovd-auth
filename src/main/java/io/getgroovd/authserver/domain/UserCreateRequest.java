package io.getgroovd.authserver.domain;

import java.util.Set;

/**
 * Objet de transfert de données (DTO) pour la création d'un utilisateur.
 *
 * <p><strong>C'est quoi un record Java ?</strong><br>
 * Un {@code record} est une classe immuable introduite en Java 16. Il génère
 * automatiquement le constructeur, les getters, {@code equals()}, {@code hashCode()}
 * et {@code toString()}. C'est idéal pour les DTOs qui transportent des données
 * sans logique métier.</p>
 *
 * <p><strong>Pourquoi un DTO séparé de l'entité ?</strong><br>
 * On ne doit jamais exposer l'entité JPA directement dans l'API REST. L'entité
 * contient des champs internes (id, expired, locked...) qu'on ne veut pas recevoir
 * depuis le client. Le DTO définit exactement ce que le client doit envoyer.</p>
 *
 * <p><strong>Exemple de payload JSON attendu :</strong></p>
 * <pre>{@code
 * {
 *   "username": "alice",
 *   "password": "monMotDePasse",
 *   "roles": ["ROLE_USER"]
 * }
 * }</pre>
 *
 * @param username le nom d'utilisateur souhaité (doit être unique)
 * @param password le mot de passe en clair — sera hashé en BCrypt avant stockage
 * @param roles    l'ensemble des noms de rôles à assigner (ex: {@code "ROLE_USER"})
 */
public record UserCreateRequest(
    String username,
    String password,
    Set<String> roles
) {
}
