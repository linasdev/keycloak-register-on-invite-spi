package com.linasdev.keycloak.spi;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.keycloak.Token;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.TokenManager;
import org.keycloak.representations.JsonWebToken;

/** A mocked Keycloak session with an in-memory single-use store and a token manager that "signs" by lookup. */
final class FakeKeycloak {
    static final String REALM_NAME = "test";
    static final String BASE_URI = "https://kc.example.com/";
    static final String ISSUER = "https://kc.example.com/realms/test";

    final KeycloakSession session = mock(KeycloakSession.class);
    final KeycloakContext context = mock(KeycloakContext.class);
    final KeycloakUriInfo uriInfo = mock(KeycloakUriInfo.class);
    final TokenManager tokens = mock(TokenManager.class);
    final SingleUseObjectProvider singleUse = mock(SingleUseObjectProvider.class);
    final RealmModel realm = mock(RealmModel.class);

    final Set<String> usedKeys = new HashSet<>();
    final Map<String, Long> ttls = new HashMap<>();
    final Map<String, ClientModel> clients = new HashMap<>();
    final List<ComponentModel> components = new ArrayList<>();
    final Map<String, JsonWebToken> signed = new HashMap<>();
    final List<RealmModel> contextRealmHistory = new ArrayList<>();

    private RealmModel contextRealm = realm;

    FakeKeycloak() {
        when(session.getContext()).thenReturn(context);
        when(session.tokens()).thenReturn(tokens);
        when(session.singleUseObjects()).thenReturn(singleUse);
        when(context.getUri()).thenReturn(uriInfo);
        when(uriInfo.getBaseUri()).thenReturn(URI.create(BASE_URI));
        when(context.getRealm()).thenAnswer(invocation -> contextRealm);
        doAnswer(invocation -> {
            contextRealm = invocation.getArgument(0);
            contextRealmHistory.add(contextRealm);
            return null;
        }).when(context).setRealm(any());

        when(realm.getName()).thenReturn(REALM_NAME);
        when(realm.getId()).thenReturn("realm-id");
        when(realm.getClientByClientId(anyString())).thenAnswer(invocation -> clients.get(invocation.<String>getArgument(0)));
        when(realm.getComponentsStream(anyString(), anyString())).thenAnswer(invocation -> components.stream());

        when(tokens.encode(any(Token.class))).thenAnswer(invocation -> {
            JsonWebToken token = invocation.getArgument(0);
            String encoded = "signed-" + token.getId();
            signed.put(encoded, token);
            return encoded;
        });
        when(tokens.decode(anyString(), eq(JsonWebToken.class))).thenAnswer(invocation -> {
            JsonWebToken token = signed.get(invocation.<String>getArgument(0));
            if (token == null) {
                throw new IllegalArgumentException("bad signature");
            }
            return token;
        });

        when(singleUse.contains(anyString())).thenAnswer(invocation -> usedKeys.contains(invocation.<String>getArgument(0)));
        when(singleUse.putIfAbsent(anyString(), anyLong())).thenAnswer(invocation -> {
            String key = invocation.getArgument(0);
            if (!usedKeys.add(key)) {
                return false;
            }
            ttls.put(key, invocation.getArgument(1));
            return true;
        });
        doAnswer(invocation -> {
            String key = invocation.getArgument(0);
            usedKeys.add(key);
            ttls.put(key, invocation.getArgument(1));
            return null;
        }).when(singleUse).put(anyString(), anyLong(), anyMap());
    }

    /** Puts the server-wide SPI options back to "nothing configured". */
    static void resetServerDefaults() {
        InviteConfig.initServerDefaults(mock(org.keycloak.Config.Scope.class));
    }

    ClientModel addClient(String clientId, boolean enabled) {
        ClientModel client = mock(ClientModel.class);
        when(client.getClientId()).thenReturn(clientId);
        when(client.isEnabled()).thenReturn(enabled);
        clients.put(clientId, client);
        return client;
    }

    void setRealmSettings(Map<String, String> values) {
        ComponentModel component = new ComponentModel();
        component.setProviderId(InviteSettingsTab.ID);
        values.forEach(component::put);
        components.add(component);
    }

    InviteService service() {
        return new InviteService(session, realm);
    }

    /** Creates, signs and returns the encoded token for an invite that passes every check. */
    String signedInvite(String clientId, String redirectUri, long validitySeconds, int useCount) {
        InviteService service = service();
        return service.encode(service.create(clientId, redirectUri, validitySeconds, useCount));
    }

    /** Signs an arbitrary token, for building deliberately malformed invites. */
    String sign(JsonWebToken token) {
        return tokens.encode(token);
    }

    /** A token that passes every check, to be broken one claim at a time. */
    JsonWebToken validToken() {
        return service().create("account", "https://app.example.com/", 3600, 1);
    }
}
