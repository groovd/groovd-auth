package io.getgroovd.authserver.shared.dto.users;

import io.getgroovd.authserver.shared.enums.RoleName;
import lombok.*;

@Builder
@Getter @Setter
@AllArgsConstructor @NoArgsConstructor
public class RoleDto {
    private RoleName name;
}