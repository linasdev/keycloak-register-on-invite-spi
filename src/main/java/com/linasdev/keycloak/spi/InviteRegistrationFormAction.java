package com.linasdev.keycloak.spi;

import java.util.List;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.events.Errors;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.JsonWebToken;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.models.utils.FormMessage;

public class InviteRegistrationFormAction implements FormAction {
    @Override
    public void buildPage(FormContext context, LoginFormsProvider form) {
    }

    @Override
    public void validate(ValidationContext context) {
        JsonWebToken token = currentInvite(context.getSession(), context.getRealm(), context);

        if (token == null) {
            MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
            context.error(Errors.INVALID_REGISTRATION);
            context.validationError(formData, List.of(new FormMessage(null, "Registration requires a valid invitation link.")));
            return;
        }

        context.success();
    }

    @Override
    public void success(FormContext context) {
        JsonWebToken token = currentInvite(context.getSession(), context.getRealm(), context);
        if (token != null) {
            new InviteService(context.getSession(), context.getRealm()).consume(token);
        }
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }

    private JsonWebToken currentInvite(KeycloakSession session, RealmModel realm, FormContext context) {
        Cookie cookie = context.getHttpRequest().getHttpHeaders().getCookies().get(InviteResource.COOKIE_NAME);

        if (cookie == null) {
            return null;
        }

        return new InviteService(session, realm).validate(cookie.getValue());
    }
}
