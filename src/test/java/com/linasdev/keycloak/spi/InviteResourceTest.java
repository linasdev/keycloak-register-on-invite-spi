package com.linasdev.keycloak.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.Token;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.services.managers.RealmManager;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.AdminRoot;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.AdminPermissions;
import org.keycloak.services.resources.admin.fgap.UserPermissionEvaluator;
import org.mockito.MockedStatic;

class InviteResourceTest {
    private FakeKeycloak keycloak;
    private ClientModel account;
    private RealmModel masterRealm;
    private AdminAuth adminAuth;
    private UserPermissionEvaluator userPermissions;
    private MockedStatic<AdminRoot> adminRoot;
    private MockedStatic<RealmManager> realmManager;
    private MockedStatic<AdminPermissions> adminPermissions;

    @BeforeEach
    void setUp() {
        FakeKeycloak.resetServerDefaults();
        keycloak = new FakeKeycloak();
        account = keycloak.addClient("account", true);
        when(account.getBaseUrl()).thenReturn("https://app.example.com/account");

        masterRealm = mock(RealmModel.class);
        adminAuth = mock(AdminAuth.class);
        when(adminAuth.getRealm()).thenReturn(masterRealm);

        userPermissions = mock(UserPermissionEvaluator.class);
        AdminPermissionEvaluator evaluator = mock(AdminPermissionEvaluator.class);
        when(evaluator.users()).thenReturn(userPermissions);

        adminRoot = mockStatic(AdminRoot.class);
        realmManager = mockStatic(RealmManager.class);
        adminPermissions = mockStatic(AdminPermissions.class);
        adminRoot.when(() -> AdminRoot.authenticateRealmAdminRequest(keycloak.session)).thenAnswer(invocation -> {
            // Keycloak's own authentication leaves the context on the token's realm
            keycloak.context.setRealm(masterRealm);
            return adminAuth;
        });
        realmManager.when(() -> RealmManager.isAdministrationRealm(masterRealm)).thenReturn(true);
        adminPermissions.when(() -> AdminPermissions.evaluator(keycloak.session, keycloak.realm, adminAuth)).thenReturn(evaluator);
    }

    @AfterEach
    void tearDown() {
        adminRoot.close();
        realmManager.close();
        adminPermissions.close();
    }

    /** A new resource per call, like Keycloak does per request, so the context starts on the URL's realm. */
    private InviteResource resource() {
        keycloak.context.setRealm(keycloak.realm);
        return new InviteResource(keycloak.session);
    }

    /** What the tests need from a response, read and closed straight away so nothing is left open. */
    private record Result(int status, Object entity, URI location, Map<String, NewCookie> cookies, MediaType mediaType) {
    }

    private static Result snapshot(Response response) {
        try (response) {
            return new Result(response.getStatus(), response.getEntity(), response.getLocation(), response.getCookies(), response.getMediaType());
        }
    }

    private Result create(InviteResource.CreateRequest request) {
        return create(resource(), request);
    }

    private static Result create(InviteResource resource, InviteResource.CreateRequest request) {
        return snapshot(resource.create(request));
    }

    private Result accept(String token) {
        return snapshot(resource().accept(token));
    }

    private Result revoke(String id) {
        return snapshot(resource().revoke(id));
    }

    private static InviteResource.CreateRequest request(String clientId, String redirectUri, Long validitySeconds, Integer useCount) {
        InviteResource.CreateRequest request = new InviteResource.CreateRequest();
        request.clientId = clientId;
        request.redirectUri = redirectUri;
        request.validitySeconds = validitySeconds;
        request.useCount = useCount;
        return request;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(Result result) {
        return (Map<String, Object>) result.entity();
    }

    private JsonWebToken tokenOf(Result created) {
        String link = (String) body(created).get("link");
        String encoded = link.substring(link.indexOf("token=") + "token=".length());
        return keycloak.signed.get(encoded);
    }

    @Test
    void createReturnsLinkIdExpiryAndUseCount() {
        Result response = create(request("account", "https://app.example.com/", 3600L, 2));

        assertThat(response.status()).isEqualTo(200);
        Map<String, Object> body = body(response);
        JsonWebToken token = tokenOf(response);
        assertThat(body.get("id")).isEqualTo(token.getId());
        assertThat(body.get("expiresAt")).isEqualTo(token.getExp());
        assertThat(body.get("useCount")).isEqualTo(2);
        assertThat((String) body.get("link")).startsWith("https://kc.example.com/realms/test/invites/accept?token=signed-");
    }

    @Test
    void createdInviteCarriesTheRequestedSettingsAndIsValid() {
        Result response = create(request("account", "https://app.example.com/after", 600L, 4));

        JsonWebToken token = keycloak.service().validate("signed-" + tokenOf(response).getId());

        assertThat(token).isNotNull();
        assertThat(InviteService.claim(token, InviteService.CLAIM_CLIENT_ID)).isEqualTo("account");
        assertThat(InviteService.claim(token, InviteService.CLAIM_REDIRECT_URI)).isEqualTo("https://app.example.com/after");
        assertThat(token.getOtherClaims().get(InviteService.CLAIM_USE_COUNT)).isEqualTo(4);
        assertThat(token.getExp() - token.getIat()).isEqualTo(600);
    }

    @Test
    void createWithoutBodyUsesTheConfiguredDefaults() {
        keycloak.addClient("web", true);
        when(keycloak.clients.get("web").getBaseUrl()).thenReturn("https://web.example.com/");
        keycloak.setRealmSettings(Map.of(
                InviteConfig.DEFAULT_CLIENT_ID, "web",
                InviteConfig.DEFAULT_VALIDITY, "900",
                InviteConfig.DEFAULT_USE_COUNT, "3"
        ));

        JsonWebToken token = tokenOf(create(null));

        assertThat(InviteService.claim(token, InviteService.CLAIM_CLIENT_ID)).isEqualTo("web");
        assertThat(token.getExp() - token.getIat()).isEqualTo(900);
        assertThat(token.getOtherClaims().get(InviteService.CLAIM_USE_COUNT)).isEqualTo(3);
    }

    @Test
    void createTreatsBlankFieldsAsMissing() {
        JsonWebToken token = tokenOf(create(request("  ", " ", null, null)));

        assertThat(InviteService.claim(token, InviteService.CLAIM_CLIENT_ID)).isEqualTo("account");
        assertThat(InviteService.claim(token, InviteService.CLAIM_REDIRECT_URI)).isEqualTo("https://app.example.com/account");
        assertThat(token.getOtherClaims().get(InviteService.CLAIM_USE_COUNT)).isEqualTo(1);
    }

    @Test
    void createRejectsUnknownClient() {
        assertThatThrownBy(() -> create(request("nope", "https://a.example.com/", null, null))).isInstanceOf(BadRequestException.class);
    }

    @Test
    void createRejectsDisabledClient() {
        keycloak.addClient("off", false);

        assertThatThrownBy(() -> create(request("off", "https://a.example.com/", null, null))).isInstanceOf(BadRequestException.class);
    }

    @Test
    void createRejectsValidityOutsideTheAllowedRange() {
        keycloak.setRealmSettings(Map.of(InviteConfig.MAX_VALIDITY, "1000"));
        InviteResource resource = resource();

        assertThatThrownBy(() -> create(resource, request(null, null, 0L, null))).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> create(resource, request(null, null, -5L, null))).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> create(resource, request(null, null, 1001L, null))).isInstanceOf(BadRequestException.class);
        assertThat(create(resource, request(null, null, 1000L, null)).status()).isEqualTo(200);
        assertThat(create(resource, request(null, null, 1L, null)).status()).isEqualTo(200);
    }

    @Test
    void createRejectsUseCountOutsideTheAllowedRange() {
        keycloak.setRealmSettings(Map.of(InviteConfig.MAX_USE_COUNT, "5"));
        InviteResource resource = resource();

        assertThatThrownBy(() -> create(resource, request(null, null, null, 0))).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> create(resource, request(null, null, null, -1))).isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> create(resource, request(null, null, null, 6))).isInstanceOf(BadRequestException.class);
        assertThat(create(resource, request(null, null, null, 5)).status()).isEqualTo(200);
    }

    @Test
    void createdInviteWithTheMaximumUseCountIsAccepted() {
        keycloak.setRealmSettings(Map.of(InviteConfig.MAX_USE_COUNT, "5"));
        Result created = create(request(null, null, null, 5));

        assertThat(keycloak.service().validate("signed-" + tokenOf(created).getId())).isNotNull();
    }

    @Test
    void createUsesAbsoluteBaseUrlAsRedirect() {
        assertThat(redirectFor(null, "https://app.example.com/account")).isEqualTo("https://app.example.com/account");
    }

    @Test
    void createResolvesRelativeBaseUrlAgainstRootUrl() {
        when(account.getRootUrl()).thenReturn("https://app.example.com");

        assertThat(redirectFor(null, "/home")).isEqualTo("https://app.example.com/home");
    }

    @Test
    void createFallsBackToRootUrlWithoutBaseUrl() {
        when(account.getRootUrl()).thenReturn("https://app.example.com/root");

        assertThat(redirectFor(null, null)).isEqualTo("https://app.example.com/root");
    }

    @Test
    void createRejectsMissingRedirectWhenTheClientHasNone() {
        when(account.getBaseUrl()).thenReturn(null);
        when(account.getRootUrl()).thenReturn(null);

        assertThatThrownBy(() -> create(request("account", null, null, null))).isInstanceOf(BadRequestException.class);
    }

    @Test
    void createRejectsRelativeBaseUrlWithoutRootUrl() {
        when(account.getBaseUrl()).thenReturn("/home");
        when(account.getRootUrl()).thenReturn(null);

        assertThatThrownBy(() -> create(request("account", null, null, null))).isInstanceOf(BadRequestException.class);
    }

    @Test
    void createRejectsMalformedRedirect() {
        assertThatThrownBy(() -> create(request("account", "http://exa mple.com/", null, null))).isInstanceOf(BadRequestException.class);
    }

    @Test
    void explicitRedirectWinsOverTheClientBaseUrl() {
        assertThat(redirectFor("https://other.example.com/", "https://app.example.com/account")).isEqualTo("https://other.example.com/");
    }

    private String redirectFor(String requested, String baseUrl) {
        when(account.getBaseUrl()).thenReturn(baseUrl);
        JsonWebToken token = tokenOf(create(request("account", requested, null, null)));
        return InviteService.claim(token, InviteService.CLAIM_REDIRECT_URI);
    }

    @Test
    void createSignsWithTheTargetRealmEvenThoughAuthenticationSwitchedTheContext() {
        RealmModel[] signingRealm = new RealmModel[1];
        when(keycloak.tokens.encode(any(Token.class))).thenAnswer(invocation -> {
            signingRealm[0] = keycloak.context.getRealm();
            return "signed-x";
        });

        create(request("account", "https://a.example.com/", null, null));

        assertThat(signingRealm[0]).isSameAs(keycloak.realm);
        assertThat(keycloak.context.getRealm()).isSameAs(masterRealm);
    }

    @Test
    void createRequiresAuthentication() {
        adminRoot.when(() -> AdminRoot.authenticateRealmAdminRequest(keycloak.session)).thenThrow(new NotAuthorizedException("Bearer"));

        assertThatThrownBy(() -> create(request("account", "https://a.example.com/", null, null))).isInstanceOf(NotAuthorizedException.class);
        verify(keycloak.tokens, never()).encode(any(Token.class));
    }

    @Test
    void createRequiresTheManageUsersPermission() {
        doThrow(new ForbiddenException()).when(userPermissions).requireManage();

        assertThatThrownBy(() -> create(request("account", "https://a.example.com/", null, null))).isInstanceOf(ForbiddenException.class);
        verify(keycloak.tokens, never()).encode(any(Token.class));
    }

    @Test
    void masterRealmAdminsMayManageAnyRealm() {
        assertThat(create(request("account", "https://a.example.com/", null, null)).status()).isEqualTo(200);
        verify(userPermissions).requireManage();
    }

    @Test
    void realmAdminsMayManageTheirOwnRealm() {
        when(adminAuth.getRealm()).thenReturn(keycloak.realm);
        realmManager.when(() -> RealmManager.isAdministrationRealm(keycloak.realm)).thenReturn(false);

        assertThat(create(request("account", "https://a.example.com/", null, null)).status()).isEqualTo(200);
    }

    @Test
    void realmAdminsMayNotManageOtherRealms() {
        RealmModel otherRealm = mock(RealmModel.class);
        when(adminAuth.getRealm()).thenReturn(otherRealm);
        realmManager.when(() -> RealmManager.isAdministrationRealm(otherRealm)).thenReturn(false);

        assertThatThrownBy(() -> create(request("account", "https://a.example.com/", null, null))).isInstanceOf(ForbiddenException.class);
        verify(userPermissions, never()).requireManage();
    }

    @Test
    void revokeInvalidatesTheInviteAndReturnsNoContent() {
        Result created = create(request("account", "https://a.example.com/", null, null));
        JsonWebToken token = tokenOf(created);

        Result revoked = revoke(token.getId());

        assertThat(revoked.status()).isEqualTo(204);
        assertThat(keycloak.service().validate("signed-" + token.getId())).isNull();
    }

    @Test
    void revokeRequiresAuthenticationAndPermission() {
        doThrow(new ForbiddenException()).when(userPermissions).requireManage();

        assertThatThrownBy(() -> revoke("abc")).isInstanceOf(ForbiddenException.class);
        assertThat(keycloak.usedKeys).doesNotContain("invite-revoked:abc");

        adminRoot.when(() -> AdminRoot.authenticateRealmAdminRequest(keycloak.session)).thenThrow(new NotAuthorizedException("Bearer"));

        assertThatThrownBy(() -> revoke("abc")).isInstanceOf(NotAuthorizedException.class);
        assertThat(keycloak.usedKeys).doesNotContain("invite-revoked:abc");
    }

    @Test
    void acceptRedirectsToRegistrationAndSetsTheInviteCookie() {
        Result created = create(request("account", "https://app.example.com/after", 3600L, 1));
        String encoded = "signed-" + tokenOf(created).getId();

        Result response = accept(encoded);

        assertThat(response.status()).isEqualTo(303);
        assertThat(response.location()).isEqualTo(URI.create("https://kc.example.com/realms/test/protocol/openid-connect/registrations"
                        + "?client_id=account&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fapp.example.com%2Fafter"));
        NewCookie cookie = response.cookies().get(InviteResource.COOKIE_NAME);
        assertThat(cookie).isNotNull();
        assertThat(cookie.getValue()).isEqualTo(encoded);
        assertThat(cookie.getPath()).isEqualTo("/realms/test");
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo(NewCookie.SameSite.STRICT);
        assertThat(cookie.getMaxAge()).isBetween(3591, 3600);
    }

    @Test
    void acceptDoesNotMarkTheCookieSecureOverPlainHttp() {
        when(keycloak.uriInfo.getBaseUri()).thenReturn(URI.create("http://localhost:8080/"));
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);

        NewCookie cookie = accept(encoded).cookies().get(InviteResource.COOKIE_NAME);

        assertThat(cookie.isSecure()).isFalse();
    }

    @Test
    void acceptRejectsInvalidTokensWithoutSettingACookie() {
        Result response = accept("forged");

        assertThat(response.status()).isEqualTo(403);
        assertThat(response.mediaType()).isEqualTo(MediaType.TEXT_HTML_TYPE);
        assertThat(response.entity().toString()).contains("invalid or has expired");
        assertThat(response.cookies()).isEmpty();
    }

    @Test
    void acceptRejectsMissingToken() {
        assertThat(accept(null).status()).isEqualTo(403);
    }

    @Test
    void acceptRejectsRevokedAndExhaustedInvites() {
        String revoked = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);
        keycloak.service().revoke(keycloak.service().validate(revoked).getId());
        String exhausted = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);
        keycloak.service().consume(keycloak.service().validate(exhausted));

        assertThat(accept(revoked).status()).isEqualTo(403);
        assertThat(accept(exhausted).status()).isEqualTo(403);
    }

    @Test
    void acceptNeedsNoAdminAuthentication() {
        adminRoot.when(() -> AdminRoot.authenticateRealmAdminRequest(keycloak.session)).thenThrow(new NotAuthorizedException("Bearer"));
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);

        assertThat(accept(encoded).status()).isEqualTo(303);
    }

    @Test
    void acceptDoesNotSpendAUse() {
        String encoded = keycloak.signedInvite("account", "https://app.example.com/", 3600, 1);

        accept(encoded);
        accept(encoded);

        assertThat(keycloak.service().validate(encoded)).isNotNull();
    }
}
