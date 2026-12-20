package com.linasdev.keycloak.spi;

import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.models.KeycloakSession;

public class InviteResourceProvider implements RealmResourceProvider {
    private final KeycloakSession session;

    public InviteResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return new InviteResource(session);
    }

    @Override
    public void close() {
    }
}
