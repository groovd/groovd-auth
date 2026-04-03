package io.getgroovd.authserver.service;


import io.getgroovd.authserver.domain.ClientCreateRequest;
import io.getgroovd.authserver.domain.MessageResponse;
import io.getgroovd.authserver.io.entity.Oauth2ClientEntity;
import io.getgroovd.authserver.io.repository.Oauth2ClientRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.stereotype.Service;

import java.util.Date;

/**
 * Implémentation de {@link ClientService} — persistance des clients OAuth2 en base de données.
 *
 * <p>Cette classe joue un double rôle :</p>
 * <ol>
 *   <li><strong>Repository OAuth2</strong> : elle implémente {@link RegisteredClientRepository},
 *       l'interface que Spring Authorization Server utilise pour retrouver les clients lors
 *       des flux OAuth2 (authorization_code, client_credentials...). Spring la détecte
 *       automatiquement comme bean {@code RegisteredClientRepository}.</li>
 *   <li><strong>Service REST</strong> : elle expose {@link #save(ClientCreateRequest)} pour
 *       créer des clients via l'endpoint {@code POST /clients}.</li>
 * </ol>
 *
 * <p><strong>Mapping des types :</strong><br>
 * Spring Security utilise des types forts ({@code ClientAuthenticationMethod},
 * {@code AuthorizationGrantType}) que Hibernate ne peut pas sérialiser directement.
 * L'entité {@link Oauth2ClientEntity} stocke donc
 * ces valeurs en {@code Set<String>}. La conversion se fait dans {@link #toRegisteredClient} :
 * chaque {@code String} est transformé en type Spring Security via leur constructeur
 * qui accepte une valeur textuelle.</p>
 *
 * <p><strong>Note sur {@link #save(RegisteredClient)} :</strong><br>
 * Cette méthode est imposée par {@code RegisteredClientRepository} mais n'est pas utilisée
 * ici — la création passe exclusivement par {@link #save(ClientCreateRequest)}. Elle est
 * laissée vide intentionnellement (no-op).</p>
 */
@Service
@RequiredArgsConstructor
public class ClientServiceImpl implements ClientService {
    private final Oauth2ClientRepository oauth2ClientRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public MessageResponse save(ClientCreateRequest clientCreateRequest) {
        Oauth2ClientEntity client = clientFromRequest(clientCreateRequest);
        oauth2ClientRepository.save(client);
        return new MessageResponse("Client created successfully with id: " + client.getId());
    }

    @Override
    public void save(RegisteredClient registeredClient) {}

    @Override
    public RegisteredClient findById(String id) {
        return toRegisteredClient(oauth2ClientRepository
                .findByClientId(id)
                .orElseThrow(() -> new IllegalArgumentException("Client not found with id: " + id)));
    }

    @Override
    public RegisteredClient findByClientId(String clientId) {
        return toRegisteredClient(oauth2ClientRepository
                .findByClientId(clientId)
                .orElseThrow(() -> new IllegalArgumentException("Client not found with clientId: " + clientId)));
    }

    private Oauth2ClientEntity clientFromRequest(ClientCreateRequest req) {
        return Oauth2ClientEntity.builder()
                .clientId(req.getClientId())
                .clientSecret(passwordEncoder.encode(req.getClientSecret()))
                .clientAuthenticationMethods(req.getClientAuthenticationMethods())
                .authorizationGrantTypes(req.getAuthorizationGrantTypes())
                .redirectUris(req.getRedirectUris())
                .scopes(req.getScopes())
                .requireProofKey(Boolean.TRUE.equals(req.getRequireProofKey()))
                .build();
    }

    private RegisteredClient toRegisteredClient(Oauth2ClientEntity client) {
        return RegisteredClient
                .withId(client.getClientId())
                .clientId(client.getClientId())
                .clientSecret(client.getClientSecret())
                .clientIdIssuedAt(new Date().toInstant())
                .clientAuthenticationMethods(methods -> client.getClientAuthenticationMethods()
                        .stream().map(ClientAuthenticationMethod::new).forEach(methods::add))
                .authorizationGrantTypes(types -> client.getAuthorizationGrantTypes()
                        .stream().map(AuthorizationGrantType::new).forEach(types::add))
                .redirectUris(redirectUris ->
                        redirectUris.addAll(client.getRedirectUris()))
                .scopes(scopes -> scopes.addAll(client.getScopes()))
                .clientSettings(ClientSettings
                        .builder()
                        .requireProofKey(client.isRequireProofKey())
                        .build()
                ).build();
    }
}
