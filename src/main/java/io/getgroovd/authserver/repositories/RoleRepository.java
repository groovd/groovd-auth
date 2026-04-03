package io.getgroovd.authserver.repositories;

import io.getgroovd.authserver.entities.users.RoleEntity;
import io.getgroovd.authserver.shared.enums.RoleName;
import org.springframework.data.repository.CrudRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface RoleRepository extends CrudRepository<RoleEntity, Long> {
    Optional<RoleEntity> findByName(RoleName name);
}