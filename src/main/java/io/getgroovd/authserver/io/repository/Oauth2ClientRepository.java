package io.getgroovd.authserver.io.repository;

import io.getgroovd.authserver.io.entity.Oauth2ClientEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface Oauth2ClientRepository extends JpaRepository<Oauth2ClientEntity, Long> {
    Optional<Oauth2ClientEntity> findByClientId(String clientId);
}
