package io.getgroovd.authserver.shared.dto;

import lombok.*;

@Builder
@Getter @Setter
@AllArgsConstructor @NoArgsConstructor
public class MessageDto {
    private String message;
}
