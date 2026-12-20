package com.linasdev.keycloak.spi;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/** Exposed at /realms/{realm}/invites. Limits come from the realm setting, SPI options or fallback values, see InviteConfig. */
public class InviteResourceProviderFactory implements RealmResourceProviderFactory {
    public static final String ID = "invites";

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public void init(Config.Scope scope) {
        InviteConfig.initServerDefaults(scope);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new InviteResourceProvider(session);
    }

    @Override
    public void close() {
    }
}
