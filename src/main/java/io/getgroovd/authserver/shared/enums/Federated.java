package io.getgroovd.authserver.shared.enums;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum Federated {
    IDP("idp");

    private final String value;
}
