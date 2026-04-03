package io.getgroovd.authserver.repositories;

import io.getgroovd.authserver.entities.clients.ClientEntity;
import org.springframework.data.repository.CrudRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface ClientRepository extends CrudRepository<ClientEntity, Long> {
    Optional<ClientEntity> findByClientId(String clientId);

}