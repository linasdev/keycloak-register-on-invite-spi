package com.linasdev.keycloak.spi;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.ws.rs.core.*;
import org.keycloak.common.util.Time;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.JsonWebToken;
import org.keycloak.services.managers.RealmManager;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.AdminRoot;
import org.keycloak.services.resources.admin.fgap.AdminPermissions;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;

public class InviteResource {
    private static final String HTTPS_REGEX = "^https?://.*";
    public static final String COOKIE_NAME = "KC_INVITE_TOKEN";

    private final KeycloakSession session;
    private final InviteConfig config;
    private final RealmModel realm;
    private final InviteService service;

    public InviteResource(KeycloakSession session) {
        this.session = session;
        this.realm = session.getContext().getRealm();
        this.config = InviteConfig.load(realm);
        this.service = new InviteService(session, realm);
    }

    public static class CreateRequest {
        /** Client the user lands in after registering. Defaults to the configured default client ID. */
        public String clientId;

        /** Optional if the client has an absolute base URL. */
        public String redirectUri;

        /** Link lifetime; defaults to the configured default, capped at the configured maximum. */
        public Long validitySeconds;

        /** How many registrations the link allows. Defaults to the configured default use count. */
        public Integer useCount;
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response create(CreateRequest createRequest) {
        requireAdmin();

        if (createRequest == null) {
            createRequest = new CreateRequest();
        }

        String clientId = config.defaultClientId();
        String redirectUri = null;
        long validitySeconds = config.defaultValiditySeconds();
        int useCount = config.defaultUseCount();

        if (createRequest.clientId != null && !createRequest.clientId.isBlank()) {
            clientId = createRequest.clientId;
        }
        if (createRequest.redirectUri != null && !createRequest.redirectUri.isBlank()) {
            redirectUri = createRequest.redirectUri;
        }
        if (createRequest.validitySeconds != null) {
            validitySeconds = createRequest.validitySeconds;
        }
        if (createRequest.useCount != null) {
            useCount = createRequest.useCount;
        }

        ClientModel client = realm.getClientByClientId(clientId);
        if (client == null || !client.isEnabled()) {
            throw new BadRequestException("clientId must be valid: " + clientId);
        }

        if (redirectUri == null || redirectUri.isBlank()) {
            redirectUri = client.getBaseUrl();

            if (redirectUri == null || redirectUri.isBlank()) {
                redirectUri = client.getRootUrl();
            } else if (!redirectUri.matches(HTTPS_REGEX)) {
                try {
                    redirectUri = UriBuilder.fromUri(client.getRootUrl()).path(client.getBaseUrl())
                            .build()
                            .toString();
                } catch (IllegalArgumentException | UriBuilderException ex) {
                    throw new BadRequestException("redirectUrl must be valid: " + redirectUri);
                }
            }
        }
        try {
            UriBuilder.fromUri(redirectUri).build();
        } catch (IllegalArgumentException | UriBuilderException ex) {
            throw new BadRequestException("redirectUrl must be valid: " + redirectUri);
        }

        if (validitySeconds < 1 || validitySeconds > config.maxValiditySeconds()) {
            throw new BadRequestException("validitySeconds must be between 1 and " + config.maxValiditySeconds());
        }
        if (useCount < 1 || useCount > config.maxUseCount()) {
            throw new BadRequestException("useCount must be between 1 and " + config.maxUseCount());
        }

        JsonWebToken token = service.create(clientId, redirectUri, validitySeconds, useCount);
        String encodedToken = service.encode(token);

        URI link = UriBuilder.fromUri(session.getContext().getUri().getBaseUri())
                .path("realms")
                .path(realm.getName())
                .path(InviteResourceProviderFactory.ID)
                .path("accept")
                .queryParam("token", encodedToken)
                .build();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", token.getId());
        out.put("link", link.toString());
        out.put("expiresAt", token.getExp());
        out.put("useCount", useCount);
        return Response.ok(out).build();
    }

    @DELETE
    @Path("{id}")
    public Response revoke(@PathParam("id") String id) {
        requireAdmin();
        service.revoke(id);
        return Response.noContent().build();
    }

    @GET
    @Path("accept")
    public Response accept(@QueryParam("token") String encodedToken) {
        JsonWebToken token = service.validate(encodedToken);
        if (token == null) {
            return Response.status(Response.Status.FORBIDDEN)
                    .type(MediaType.TEXT_HTML)
                    .entity("<h1>This invitation link is invalid or has expired.</h1>")
                    .build();
        }

        URI registrationUri = UriBuilder.fromUri(session.getContext().getUri().getBaseUri())
                .path("realms")
                .path(realm.getName())
                .path("protocol/openid-connect/registrations")
                .queryParam("client_id", InviteService.claim(token, InviteService.CLAIM_CLIENT_ID))
                .queryParam("response_type", "code")
                .queryParam("scope", "openid")
                .queryParam("redirect_uri", InviteService.claim(token, InviteService.CLAIM_REDIRECT_URI))
                .build();

        NewCookie cookie = new NewCookie.Builder(COOKIE_NAME)
                .value(encodedToken)
                .path("/realms/" + realm.getName())
                .maxAge((int) Math.max(1, token.getExp() - Time.currentTimeSeconds()))
                .httpOnly(true)
                .secure("https".equalsIgnoreCase(session.getContext().getUri().getBaseUri().getScheme()))
                .sameSite(NewCookie.SameSite.STRICT)
                .build();

        return Response.seeOther(registrationUri)
                .cookie(cookie)
                .build();
    }

    private void requireAdmin() {
        AdminAuth auth = AdminRoot.authenticateRealmAdminRequest(session);

        if (!RealmManager.isAdministrationRealm(auth.getRealm()) && !auth.getRealm().equals(realm)) {
            throw new ForbiddenException();
        }

        AdminPermissions.evaluator(session, realm, auth)
                .users()
                .requireManage();
    }
}
