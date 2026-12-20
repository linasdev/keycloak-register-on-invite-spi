package com.linasdev.keycloak.spi;

import java.util.Map;
import java.util.UUID;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.common.util.Time;
import org.keycloak.services.Urls;

public class InviteService {
    private static final long CLOCK_SKEW_SECONDS = 60;
    private static final String REVOKED_PREFIX = "invite-revoked:";
    private static final String USED_PREFIX = "invite-used:";

    public static final String TOKEN_TYPE = "JWT";
    public static final String CLAIM_CLIENT_ID = "invite_client_id";
    public static final String CLAIM_REDIRECT_URI = "invite_redirect_uri";
    public static final String CLAIM_USE_COUNT = "invite_use_count";

    private final KeycloakSession session;
    private final RealmModel realm;

    public InviteService(KeycloakSession session, RealmModel realm) {
        this.session = session;
        this.realm = realm;
    }

    public JsonWebToken create(String clientId, String redirectUri, long validitySeconds, int useCount) {
        JsonWebToken token = new JsonWebToken();
        token.id(UUID.randomUUID().toString());
        token.type(TOKEN_TYPE);
        token.issuer(issuer());
        token.iat(Time.currentTimeSeconds());
        token.exp(Time.currentTimeSeconds() + validitySeconds);
        token.setOtherClaims(CLAIM_CLIENT_ID, clientId);
        token.setOtherClaims(CLAIM_REDIRECT_URI, redirectUri);
        token.setOtherClaims(CLAIM_USE_COUNT, useCount);
        return token;
    }

    /** Token signing uses the context realm's keys, so the context must point at this realm, not the admin's. */
    public String encode(JsonWebToken token) {
        KeycloakContext context = session.getContext();
        RealmModel previous = context.getRealm();
        context.setRealm(realm);

        try {
            return session.tokens().encode(token);
        } finally {
            context.setRealm(previous);
        }
    }

    /** Returns the verified token or null if the signature, type, issuer, expiry, claims, revocation or usage check fails. */
    public JsonWebToken validate(String encodedToken) {
        if (encodedToken == null || encodedToken.isBlank()) {
            return null;
        }

        JsonWebToken token;
        try {
            token = session.tokens().decode(encodedToken, JsonWebToken.class);
        } catch (RuntimeException e) {
            return null;
        }

        if (token == null || token.getId() == null || token.getExp() == null) {
            return null;
        }

        if (!TOKEN_TYPE.equals(token.getType()) || !issuer().equals(token.getIssuer()) || token.getExp() <= Time.currentTimeSeconds()) {
            return null;
        }

        if (!hasValidClaims(token)) {
            return null;
        }

        SingleUseObjectProvider store = session.singleUseObjects();
        // Uses are claimed in order, so the last slot being taken means every use is spent.
        if (store.contains(REVOKED_PREFIX + token.getId())
                || store.contains(useKey(token.getId(), useCount(token)))) {
            return null;
        }
        return token;
    }

    /** The token is signed, so these only fail for tokens we did not create or whose settings changed since. */
    private boolean hasValidClaims(JsonWebToken token) {
        String clientId = claim(token, CLAIM_CLIENT_ID);
        String redirectUri = claim(token, CLAIM_REDIRECT_URI);
        Object useCount = token.getOtherClaims().get(CLAIM_USE_COUNT);

        if (token.getIat() == null || token.getIat() > Time.currentTimeSeconds() + CLOCK_SKEW_SECONDS || token.getExp() <= token.getIat()) {
            return false;
        }

        if (clientId == null || clientId.isBlank() || redirectUri == null || redirectUri.isBlank()) {
            return false;
        }

        ClientModel client = realm.getClientByClientId(clientId);
        if (client == null || !client.isEnabled()) {
            return false;
        }

        return useCount instanceof Number useCountNumber
                && useCountNumber.doubleValue() == useCountNumber.intValue()
                && useCountNumber.intValue() >= 1
                && useCountNumber.intValue() <= InviteConfig.load(realm).maxUseCount();
    }

    public void revoke(String id) {
        session.singleUseObjects().put(REVOKED_PREFIX + id, InviteConfig.load(realm).maxValiditySeconds(), Map.of());
    }

    /** Claims one use of the invite. Returns false if all uses are already spent. */
    public void consume(JsonWebToken token) {
        long ttl = Math.max(1, token.getExp() - Time.currentTimeSeconds()) + CLOCK_SKEW_SECONDS;
        int total = useCount(token);
        for (int i = 1; i <= total; i++) {
            if (session.singleUseObjects().putIfAbsent(useKey(token.getId(), i), ttl)) {
                return;
            }
        }
    }

    public static String claim(JsonWebToken token, String name) {
        Object v = token.getOtherClaims().get(name);
        return v == null ? null : v.toString();
    }

    private static String useKey(String id, int n) {
        return USED_PREFIX + id + ":" + n;
    }

    private static int useCount(JsonWebToken token) {
        Object v = token.getOtherClaims().get(CLAIM_USE_COUNT);
        return v instanceof Number n ? Math.max(1, n.intValue()) : 1;
    }

    private String issuer() {
        return Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName());
    }
}
