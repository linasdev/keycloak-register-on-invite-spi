package com.linasdev.keycloak.spi;

import java.util.List;
import java.util.Map;
import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.ui.extend.UiTabProvider;
import org.keycloak.services.ui.extend.UiTabProviderFactory;

/** Declarative admin console tab (requires --features=declarative-ui) holding the per-realm invite settings. */
public class InviteSettingsTab implements UiTabProvider, UiTabProviderFactory<ComponentModel> {
    public static final String ID = "Register on invite settings";

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public String getHelpText() {
        return "Limits for invite links created through the register on invite API.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return InviteConfig.PROPERTIES;
    }

    @Override
    public String getPath() {
        return "/:realm/realm-settings/:tab";
    }

    @Override
    public Map<String, String> getParams() {
        return Map.of("tab", "register-on-invite");
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model) throws ComponentValidationException {
        String defaultClientId = requireNonBlank(model, InviteConfig.DEFAULT_CLIENT_ID);
        long defaultValiditySeconds = requireLong(model, InviteConfig.DEFAULT_VALIDITY);
        long maxValiditySeconds = requireLong(model, InviteConfig.MAX_VALIDITY);
        int defaultUseCount = requireInt(model, InviteConfig.DEFAULT_USE_COUNT);
        int maxUseCount = requireInt(model, InviteConfig.MAX_USE_COUNT);

        if (realm.getClientByClientId(defaultClientId) == null) {
            throw new ComponentValidationException("Default client ID must be the ID of an existing client in this realm");
        }

        if (defaultValiditySeconds > maxValiditySeconds) {
            throw new ComponentValidationException("Default validity must not exceed maximum validity");
        }

        if (defaultUseCount > maxUseCount) {
            throw new ComponentValidationException("Default use count must not exceed maximum use count");
        }
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    private static String requireNonBlank(ComponentModel model, String key) {
        String value = model.get(key);

        if (value != null) {
            String trimmedValue = value.trim();

            if (!trimmedValue.isBlank()) {
                return trimmedValue;
            }
        }

        throw new ComponentValidationException(key + " must not be blank");
    }

    private static long requireLong(ComponentModel model, String key) {
        try {
            long value = Long.parseLong(model.get(key).trim());

            if (value > 0) {
                return value;
            }
        } catch (RuntimeException e) {
            // falls through to the error below
        }

        throw new ComponentValidationException(key + " must be a positive whole number");
    }

    private static int requireInt(ComponentModel model, String key) {
        try {
            int value = Integer.parseInt(model.get(key).trim());

            if (value > 0) {
                return value;
            }
        } catch (RuntimeException e) {
            // falls through to the error below
        }

        throw new ComponentValidationException(key + " must be a positive whole number below " + Integer.MAX_VALUE);
    }
}
