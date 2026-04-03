package io.getgroovd.authserver.services;


import io.getgroovd.authserver.shared.dto.MessageDto;
import io.getgroovd.authserver.shared.dto.clients.ClientDto;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

public interface ClientService extends RegisteredClientRepository {
    MessageDto createClient(ClientDto request);
}
