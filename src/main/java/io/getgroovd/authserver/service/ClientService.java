package io.getgroovd.authserver.service;

import io.getgroovd.authserver.domain.ClientCreateRequest;
import io.getgroovd.authserver.domain.MessageResponse;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/**
 * Service de gestion des clients OAuth2.
 *
 * <p>Cette interface étend {@link RegisteredClientRepository}, le contrat de Spring
 * Authorization Server pour la gestion des clients OAuth2. En l'étendant ici,
 * l'implémentation ({@link ClientServiceImpl}) est automatiquement détectée par
 * Spring comme le bean {@code RegisteredClientRepository} — sans avoir à le déclarer
 * manuellement dans la configuration.</p>
 *
 * <p><strong>Pourquoi étendre RegisteredClientRepository ?</strong><br>
 * Spring Authorization Server cherche un bean de type {@code RegisteredClientRepository}
 * au démarrage pour savoir où chercher les clients. Si tu l'implémentes directement
 * dans ton service, Spring le trouve sans configuration supplémentaire. C'est le pattern
 * recommandé pour intégrer une persistance custom.</p>
 *
 * <p>{@code RegisteredClientRepository} impose trois méthodes :</p>
 * <ul>
 *   <li>{@code save(RegisteredClient)} — appelé par le serveur pour persister un client</li>
 *   <li>{@code findById(String)} — recherche par identifiant interne</li>
 *   <li>{@code findByClientId(String)} — recherche par {@code client_id} OAuth2</li>
 * </ul>
 *
 * <p>Cette interface y ajoute {@link #save(ClientCreateRequest)} pour exposer
 * un endpoint REST de création de client à partir d'un DTO HTTP.</p>
 */
public interface ClientService extends RegisteredClientRepository {

    /**
     * Crée et persiste un nouveau client OAuth2 à partir d'un DTO de création.
     *
     * @param clientCreateRequest les données du client à créer
     * @return un message de confirmation avec l'identifiant du client créé
     */
    MessageResponse save(ClientCreateRequest clientCreateRequest);
}
