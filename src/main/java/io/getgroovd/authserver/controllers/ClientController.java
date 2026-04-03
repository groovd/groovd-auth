package io.getgroovd.authserver.controllers;

import io.getgroovd.authserver.domains.request.ClientCreateRequest;
import io.getgroovd.authserver.domains.response.MessageResponse;
import io.getgroovd.authserver.mappers.ClientMapper;
import io.getgroovd.authserver.services.ClientService;
import io.getgroovd.authserver.shared.dto.MessageDto;
import io.getgroovd.authserver.shared.dto.clients.ClientDto;
import lombok.RequiredArgsConstructor;
import org.modelmapper.ModelMapper;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/clients")
@RequiredArgsConstructor
public class ClientController {
    private final ClientService clientService;
    private final ModelMapper modelMapper;

    @PostMapping(
            consumes = {MediaType.APPLICATION_JSON_VALUE, MediaType.APPLICATION_XML_VALUE},
            produces = {MediaType.APPLICATION_JSON_VALUE, MediaType.APPLICATION_XML_VALUE}
    )
    public ResponseEntity<MessageResponse> createClient(@RequestBody ClientCreateRequest client) {
        ClientDto clientDto = ClientMapper.clientRequestToDto(client);
        MessageDto messageDto = clientService.createClient(clientDto);
        MessageResponse response = modelMapper.map(messageDto, MessageResponse.class);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }


}

