package io.getgroovd.authserver.service;

import io.getgroovd.authserver.domain.MessageResponse;
import io.getgroovd.authserver.domain.UserCreateRequest;
import org.springframework.security.core.userdetails.UserDetailsService;

/**
 * Interface du service de gestion des utilisateurs.
 *
 * <p><strong>Pourquoi une interface ?</strong><br>
 * En Java, définir une interface avant l'implémentation est une bonne pratique
 * (principe d'inversion de dépendance — le "D" de SOLID). Les classes qui dépendent
 * de ce service ({@link io.getgroovd.authserver.controller.AuthController}) connaissent
 * uniquement ce contrat, pas les détails d'implémentation. Cela facilite les tests
 * et les éventuels changements d'implémentation.</p>
 *
 * <p><strong>Pourquoi étendre UserDetailsService ?</strong><br>
 * {@link UserDetailsService} est l'interface que Spring Security utilise pour charger
 * un utilisateur par son nom lors de l'authentification. En l'étendant ici, on regroupe
 * dans un seul service les deux responsabilités liées aux utilisateurs :
 * la création de compte et le chargement pour l'authentification.</p>
 *
 * @see UserDetailsServiceImpl
 */
public interface AppUserService extends UserDetailsService {

    /**
     * Crée un nouvel utilisateur en base de données.
     *
     * @param userCreateRequest les données du nouvel utilisateur (username, password, roles)
     * @return un message confirmant la création
     */
    MessageResponse createUser(UserCreateRequest userCreateRequest);
}
