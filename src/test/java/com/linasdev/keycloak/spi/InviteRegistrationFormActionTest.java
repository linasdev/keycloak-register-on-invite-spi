package com.linasdev.keycloak.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.events.Errors;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.utils.FormMessage;
import org.mockito.ArgumentCaptor;

class InviteRegistrationFormActionTest {
    private final InviteRegistrationFormAction action = new InviteRegistrationFormAction();
    private FakeKeycloak keycloak;
    private Map<String, Cookie> cookies;
    private MultivaluedMap<String, String> formData;
    private ValidationContext validationContext;
    private HttpRequest request;

    @BeforeEach
    void setUp() {
        keycloak = new FakeKeycloak();
        keycloak.addClient("account", true);
        FakeKeycloak.resetServerDefaults();

        cookies = new HashMap<>();
        formData = new MultivaluedHashMap<>();
        formData.putSingle("username", "bob");

        HttpHeaders headers = mock(HttpHeaders.class);
        when(headers.getCookies()).thenReturn(cookies);
        request = mock(HttpRequest.class);
        when(request.getHttpHeaders()).thenReturn(headers);
        when(request.getDecodedFormParameters()).thenReturn(formData);

        validationContext = mock(ValidationContext.class);
        when(validationContext.getSession()).thenReturn(keycloak.session);
        when(validationContext.getRealm()).thenReturn(keycloak.realm);
        when(validationContext.getHttpRequest()).thenReturn(request);
    }

    private FormContext formContext() {
        FormContext context = mock(FormContext.class);
        when(context.getSession()).thenReturn(keycloak.session);
        when(context.getRealm()).thenReturn(keycloak.realm);
        when(context.getHttpRequest()).thenReturn(request);
        return context;
    }

    private void cookie(String value) {
        cookies.put(InviteResource.COOKIE_NAME, new Cookie.Builder(InviteResource.COOKIE_NAME).value(value).build());
    }

    @Test
    void validatePassesWithAValidInviteCookie() {
        cookie(keycloak.signedInvite("account", "https://app.example.com/", 3600, 1));

        action.validate(validationContext);

        verify(validationContext).success();
        verify(validationContext, never()).error(any());
    }

    @Test
    void validateRejectsRegistrationWithoutCookie() {
        action.validate(validationContext);

        verify(validationContext).error(Errors.INVALID_REGISTRATION);
        verify(validationContext, never()).success();
    }

    @Test
    @SuppressWarnings("unchecked")
    void validateShowsAMessageAndKeepsTheFormData() {
        action.validate(validationContext);

        ArgumentCaptor<List<FormMessage>> messages = ArgumentCaptor.forClass(List.class);
        verify(validationContext).validationError(eq(formData), messages.capture());
        assertThat(messages.getValue()).hasSize(1).first().extracting(FormMessage::getMessage).asString().contains("invitation");
    }

    @Test
    void validateRejectsCookieThatIsNotASignedInvite() {
        cookie("forged");

        action.validate(validationContext);

        verify(validationContext).error(Errors.INVALID_REGISTRATION);
        verify(validationContext, never()).success();
    }

    @Test
    void validateRejectsRevokedInvite() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);
        keycloak.service().revoke(keycloak.service().validate(encoded).getId());
        cookie(encoded);

        action.validate(validationContext);

        verify(validationContext).error(Errors.INVALID_REGISTRATION);
    }

    @Test
    void validateRejectsInviteWhoseUsesAreSpent() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);
        keycloak.service().consume(keycloak.service().validate(encoded));
        cookie(encoded);

        action.validate(validationContext);

        verify(validationContext).error(Errors.INVALID_REGISTRATION);
    }

    @Test
    void validateDoesNotSpendAUse() {
        cookie(keycloak.signedInvite("account", "https://app.example.com/", 3600, 1));

        action.validate(validationContext);
        action.validate(validationContext);

        verify(validationContext, org.mockito.Mockito.times(2)).success();
        assertThat(keycloak.usedKeys).noneMatch(key -> key.startsWith("invite-used:"));
    }

    @Test
    void successSpendsOneUse() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 2);
        cookie(encoded);

        action.success(formContext());

        assertThat(keycloak.usedKeys).filteredOn(key -> key.startsWith("invite-used:")).hasSize(1);
        assertThat(keycloak.service().validate(encoded)).as("one of two uses is still left").isNotNull();
    }

    @Test
    void successSpendsTheLastUseAndInvalidatesTheInvite() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);
        cookie(encoded);

        action.success(formContext());

        assertThat(keycloak.service().validate(encoded)).isEqualTo(null);
    }

    @Test
    void successDoesNothingWithoutAValidInvite() {
        action.success(formContext());
        cookie("forged");
        action.success(formContext());

        assertThat(keycloak.usedKeys).isEmpty();
    }

    @Test
    void behavesAsAFormActionWithoutAUser() {
        assertThat(action.requiresUser()).isFalse();
        assertThat(action.configuredFor(keycloak.session, keycloak.realm, null)).isTrue();
        action.setRequiredActions(keycloak.session, keycloak.realm, null);
        action.buildPage(formContext(), null);
        action.close();
    }
}
