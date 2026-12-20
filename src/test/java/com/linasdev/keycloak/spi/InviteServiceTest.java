package com.linasdev.keycloak.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.Token;
import org.keycloak.common.util.Time;
import org.keycloak.representations.JsonWebToken;

class InviteServiceTest {
    private FakeKeycloak keycloak;
    private InviteService service;

    @BeforeEach
    void setUp() {
        keycloak = new FakeKeycloak();
        keycloak.addClient("account", true);
        service = keycloak.service();
        FakeKeycloak.resetServerDefaults();
    }

    private String sign(JsonWebToken token) {
        return keycloak.sign(token);
    }

    @Test
    void createBuildsTokenWithAllClaims() {
        long before = Time.currentTimeSeconds();

        JsonWebToken token = service.create("account", "https://app.example.com/", 3600, 3);

        assertThat(token.getId()).isNotNull();
        assertThat(token.getType()).isEqualTo(InviteService.TOKEN_TYPE);
        assertThat(token.getIssuer()).isEqualTo(FakeKeycloak.ISSUER);
        assertThat(token.getIat()).isBetween(before, Time.currentTimeSeconds());
        assertThat(token.getExp()).isEqualTo(token.getIat() + 3600);
        assertThat(InviteService.claim(token, InviteService.CLAIM_CLIENT_ID)).isEqualTo("account");
        assertThat(InviteService.claim(token, InviteService.CLAIM_REDIRECT_URI)).isEqualTo("https://app.example.com/");
        assertThat(token.getOtherClaims().get(InviteService.CLAIM_USE_COUNT)).isEqualTo(3);
    }

    @Test
    void createGivesEveryTokenADifferentId() {
        assertThat(keycloak.validToken().getId()).isNotEqualTo(keycloak.validToken().getId());
    }

    @Test
    void claimReturnsNullForMissingClaim() {
        assertThat(InviteService.claim(keycloak.validToken(), "nope")).isNull();
    }

    @Test
    void encodeSignsWithTheServiceRealmAndRestoresTheContext() {
        org.keycloak.models.RealmModel adminRealm = org.mockito.Mockito.mock(org.keycloak.models.RealmModel.class);
        keycloak.context.setRealm(adminRealm);
        org.keycloak.models.RealmModel[] realmDuringSigning = new org.keycloak.models.RealmModel[1];
        when(keycloak.tokens.encode(any(Token.class))).thenAnswer(invocation -> {
            realmDuringSigning[0] = keycloak.context.getRealm();
            return "signed";
        });

        String encoded = service.encode(keycloak.validToken());

        assertThat(encoded).isEqualTo("signed");
        assertThat(realmDuringSigning[0]).isSameAs(keycloak.realm);
        assertThat(keycloak.context.getRealm()).isSameAs(adminRealm);
    }

    @Test
    void encodeRestoresTheContextWhenSigningFails() {
        org.keycloak.models.RealmModel adminRealm = org.mockito.Mockito.mock(org.keycloak.models.RealmModel.class);
        keycloak.context.setRealm(adminRealm);
        when(keycloak.tokens.encode(any(Token.class))).thenThrow(new IllegalStateException("no key"));

        assertThatThrownBy(() -> service.encode(keycloak.validToken())).isInstanceOf(IllegalStateException.class);

        assertThat(keycloak.context.getRealm()).isSameAs(adminRealm);
    }

    @Test
    void validateAcceptsFreshInvite() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);

        JsonWebToken token = service.validate(encoded);

        assertThat(token).isNotNull();
        assertThat(InviteService.claim(token, InviteService.CLAIM_CLIENT_ID)).isEqualTo("account");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void validateRejectsMissingToken(String encoded) {
        assertThat(service.validate(encoded)).isNull();
    }

    @Test
    void validateRejectsTokensThatFailSignatureVerification() {
        assertThat(service.validate("not-a-signed-token")).isNull();
    }

    @Test
    void validateRejectsTokenWithoutIdOrExpiry() {
        JsonWebToken noId = keycloak.validToken();
        noId.id(null);
        JsonWebToken noExp = keycloak.validToken();
        noExp.exp(null);

        assertThat(service.validate(keycloak.tokens.encode(noId))).isNull();
        assertThat(service.validate(keycloak.tokens.encode(noExp))).isNull();
    }

    @Test
    void validateRejectsWrongType() {
        JsonWebToken token = keycloak.validToken();
        token.type("Bearer");

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsWrongIssuer() {
        JsonWebToken token = keycloak.validToken();
        token.issuer("https://kc.example.com/realms/other");

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsExpiredToken() {
        JsonWebToken token = keycloak.validToken();
        token.iat(Time.currentTimeSeconds() - 7200);
        token.exp(Time.currentTimeSeconds() - 3600);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsMissingIssuedAt() {
        JsonWebToken token = keycloak.validToken();
        token.iat(null);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsTokenIssuedInTheFuture() {
        JsonWebToken token = keycloak.validToken();
        token.iat(Time.currentTimeSeconds() + 600);
        token.exp(Time.currentTimeSeconds() + 4200);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateToleratesSmallClockSkew() {
        JsonWebToken token = keycloak.validToken();
        token.iat(Time.currentTimeSeconds() + 30);
        token.exp(Time.currentTimeSeconds() + 3630);

        assertThat(service.validate(sign(token))).isNotNull();
    }

    @Test
    void validateRejectsExpiryNotAfterIssuedAt() {
        JsonWebToken token = keycloak.validToken();
        token.iat(Time.currentTimeSeconds());
        token.exp(token.getIat());

        assertThat(service.validate(sign(token))).isNull();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void validateRejectsMissingClientId(String clientId) {
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_CLIENT_ID, clientId);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsUnknownClient() {
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_CLIENT_ID, "deleted-client");

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsDisabledClient() {
        keycloak.addClient("disabled", false);
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_CLIENT_ID, "disabled");

        assertThat(service.validate(sign(token))).isNull();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"  "})
    void validateRejectsMissingRedirectUri(String redirectUri) {
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_REDIRECT_URI, redirectUri);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsMissingUseCount() {
        JsonWebToken token = keycloak.validToken();
        token.getOtherClaims().remove(InviteService.CLAIM_USE_COUNT);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsNonNumericUseCount() {
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_USE_COUNT, "3");

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsFractionalUseCount() {
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_USE_COUNT, 1.5);

        assertThat(service.validate(sign(token))).isNull();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void validateRejectsNonPositiveUseCount(int useCount) {
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_USE_COUNT, useCount);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateRejectsUseCountAboveCurrentMaximum() {
        keycloak.setRealmSettings(Map.of(InviteConfig.MAX_USE_COUNT, "5"));
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_USE_COUNT, 6);

        assertThat(service.validate(sign(token))).isNull();
    }

    @Test
    void validateAcceptsUseCountEqualToMaximum() {
        keycloak.setRealmSettings(Map.of(InviteConfig.MAX_USE_COUNT, "5"));
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_USE_COUNT, 5);

        assertThat(service.validate(sign(token))).as("the API allows useCount == maxUseCount, so validate must too").isNotNull();
    }

    @Test
    void validateRejectsRevokedInvite() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);
        JsonWebToken token = service.validate(encoded);

        service.revoke(token.getId());

        assertThat(service.validate(encoded)).isNull();
    }

    @Test
    void revokeStoresMarkerForTheConfiguredMaximumValidity() {
        keycloak.setRealmSettings(Map.of(InviteConfig.MAX_VALIDITY, "1234"));

        service.revoke("abc");

        assertThat(keycloak.usedKeys).contains("invite-revoked:abc");
        assertThat(keycloak.ttls.get("invite-revoked:abc")).isEqualTo(1234L);
    }

    @Test
    void singleUseInviteIsRejectedAfterOneUse() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);

        JsonWebToken token = service.validate(encoded);
        service.consume(token);

        assertThat(service.validate(encoded)).isNull();
    }

    @Test
    void multiUseInviteWorksUntilTheLastUseIsSpent() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 3);

        for (int use = 1; use <= 3; use++) {
            JsonWebToken token = service.validate(encoded);
            assertThat(token).as("use " + use + " should still be allowed").isNotNull();
            service.consume(token);
        }

        assertThat(service.validate(encoded)).isNull();
    }

    @Test
    void consumeClaimsSlotsInOrderAndStopsAtTheFirstFreeOne() {
        JsonWebToken token = keycloak.validToken();
        token.setOtherClaims(InviteService.CLAIM_USE_COUNT, 3);

        service.consume(token);
        service.consume(token);

        assertThat(keycloak.usedKeys).contains("invite-used:" + token.getId() + ":1", "invite-used:" + token.getId() + ":2");
        assertThat(keycloak.usedKeys).doesNotContain("invite-used:" + token.getId() + ":3");
    }

    @Test
    void consumeNeverClaimsMoreSlotsThanTheUseCount() {
        JsonWebToken token = keycloak.validToken();

        service.consume(token);
        service.consume(token);
        service.consume(token);

        assertThat(keycloak.usedKeys).filteredOn(key -> key.startsWith("invite-used:")).hasSize(1);
    }

    @Test
    void consumeKeepsUsageMarkersUntilAfterTheInviteExpires() {
        JsonWebToken token = keycloak.validToken();

        service.consume(token);

        long ttl = keycloak.ttls.get("invite-used:" + token.getId() + ":1");
        assertThat(ttl).as("marker must outlive the 3600s invite").isBetween(3601L, 3661L);
    }
}
