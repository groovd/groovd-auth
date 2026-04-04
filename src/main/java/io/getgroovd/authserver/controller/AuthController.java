package io.getgroovd.authserver.controller;

import io.getgroovd.authserver.domain.MessageResponse;
import io.getgroovd.authserver.domain.UserCreateRequest;
import io.getgroovd.authserver.service.AppUserService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Contrôleur REST exposant les endpoints de gestion des comptes utilisateurs.
 *
 * <p>Ce contrôleur est mappé sur {@code /auth/**}, un chemin explicitement
 * exclu de l'authentification dans {@link io.getgroovd.authserver.configs.SecurityConfig}
 * via {@code permitAll()} — sans quoi un utilisateur ne pourrait pas créer son compte
 * s'il n'est pas encore connecté.</p>
 *
 * <p><strong>Endpoints disponibles :</strong></p>
 * <pre>
 * POST /auth   → Créer un utilisateur
 * </pre>
 */
@Slf4j
@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AppUserService userService;

    /**
     * Crée un nouvel utilisateur dans le système.
     *
     * <p><strong>Exemple de requête :</strong></p>
     * <pre>{@code
     * POST /auth
     * Content-Type: application/json
     *
     * {
     *   "username": "alice",
     *   "password": "monMotDePasse",
     *   "roles": ["ROLE_USER"]
     * }
     * }</pre>
     *
     * <p><strong>Réponse en cas de succès ({@code 201 Created}) :</strong></p>
     * <pre>{@code
     * { "message": "User created successfully." }
     * }</pre>
     *
     * @param userCreateRequest le corps de la requête désérialisé depuis le JSON
     * @return {@code 201 Created} avec un message de confirmation
     */
    @RequestMapping
    public ResponseEntity<MessageResponse> registerUser(
            @RequestBody UserCreateRequest userCreateRequest) {
        return ResponseEntity
                .status(HttpStatus.CREATED)
                .body(userService.createUser(userCreateRequest));
    }
}
