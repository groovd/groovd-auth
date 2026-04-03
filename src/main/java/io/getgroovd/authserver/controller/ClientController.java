package io.getgroovd.authserver.controller;

import io.getgroovd.authserver.domain.ClientCreateRequest;
import io.getgroovd.authserver.domain.MessageResponse;
import io.getgroovd.authserver.service.ClientService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Contrôleur REST pour la gestion des clients OAuth2.
 *
 * <p>Expose l'endpoint {@code POST /clients} pour enregistrer de nouveaux clients
 * OAuth2 en base de données. Cet endpoint est accessible sans authentification
 * (configuré en {@code permitAll} dans {@code SecurityConfig}) car il est destiné
 * à l'enregistrement initial des applications clientes.</p>
 *
 * <p><strong>En production</strong>, cet endpoint devrait être sécurisé (accès admin,
 * IP whitelisting...) car il permet de créer des clients OAuth2 avec des droits
 * potentiellement étendus.</p>
 */
@RestController
@RequestMapping("/clients")
@RequiredArgsConstructor
public class ClientController {
    private final ClientService clientService;

    @PostMapping
    public ResponseEntity<MessageResponse> createClient(
            @RequestBody ClientCreateRequest request
            ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(clientService.save(request));
    }
}
