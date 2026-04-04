package io.getgroovd.authserver.domain;

/**
 * Réponse générique renvoyée par l'API pour les opérations sans données à retourner.
 *
 * <p>Utilisée quand une opération réussit mais qu'il n'y a pas d'objet métier
 * à retourner — par exemple après la création d'un utilisateur. Au lieu de renvoyer
 * {@code 201 Created} avec un body vide (peu explicite), on renvoie un message
 * lisible par le client.</p>
 *
 * <p><strong>Exemple de réponse JSON :</strong></p>
 * <pre>{@code
 * { "message": "User created successfully." }
 * }</pre>
 *
 * @param message le message descriptif du résultat de l'opération
 */
public record MessageResponse(String message) {
}
