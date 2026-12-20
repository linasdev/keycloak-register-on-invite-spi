# Keycloak Register on Invite SPI

> [!WARNING]
> **This project was generated with AI assistance.**
> The code, tests, configuration and this documentation were written by an AI coding assistant (Claude, via OpenCode). They have not had a full independent human security review, and the extension has not been tested against a running Keycloak server. The tests use mocked Keycloak classes, so the admin authentication, token signing, registration flow and flow step settings are untested in a real server. Review the code and test it in your own environment before using it in production.

Invite-only registration for Keycloak 26.8. Admins create time-limited invite links through an admin API. Opening a link gives access to the realm's registration page, and registration without a valid invite is rejected.

Requires Java 25 and Keycloak 26.8.3 (the version it is built against).

## Build / install

    mvn package
    cp target/keycloak-register-on-invite-spi-1.0.0.jar $KC_HOME/providers/
    bin/kc.sh build

`mvn package` also runs the tests. Run only the tests with `mvn test`.

## Enable

1. Realm settings → Login → enable **User registration**.
2. Authentication → duplicate the **registration** flow. In the copy, open the **Registration form** sub-flow, add the step **Invite Token Validation** and set it to *Required*. Then bind the copy as the Registration flow. Without an invite, registration is rejected.

## Create an invite (admin API)

    curl -X POST $KC/realms/myrealm/invites \
      -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
      -d '{"clientId":"account","validitySeconds":3600,"useCount":5}'

The token needs the manage-users permission on the realm. A master realm admin can manage any realm, and an admin of another realm can only manage their own.

All body fields are optional:

| Field             | Default                      | Rules |
| ----------------- | ---------------------------- | ----- |
| `clientId`        | the default client ID        | an existing, enabled client of the realm |
| `redirectUri`     | the client's base URL        | a valid URI. Falls back to the client's base URL (resolved against its root URL if relative), then to its root URL. Required if the client has neither. |
| `validitySeconds` | the default validity         | 1 to the maximum validity |
| `useCount`        | the default use count        | 1 to the maximum use count. How many registrations the link allows. |

Response: `id`, `link`, `expiresAt` (Unix seconds) and `useCount`. Share the `link` with the person you are inviting.

Revoke an invite with `DELETE /realms/myrealm/invites/{id}` (the `id` from the response). It returns `204`.

## Configuration

Each value is resolved in this order: realm setting, then server option, then built-in default.

| Setting            | Built-in default | Meaning |
| ------------------ | ---------------- | ------- |
| Default client ID  | `account`        | client used when a request has no `clientId` |
| Default validity   | 7 days           | link lifetime when a request has no `validitySeconds` |
| Maximum validity   | 30 days          | longest lifetime a link may be created with |
| Default use count  | 1                | uses when a request has no `useCount` |
| Maximum use count  | 100              | most uses a link may be created with |

A default is capped at its maximum.

**Per realm (admin console):** open Authentication → your registration flow and click the gear icon on the **Invite Token Validation** step. The settings are stored with that step, so they apply to the realm whose registration flow contains it. If the step has no saved settings, or isn't in the realm's registration flow, the server options and then the built-in defaults apply. Values that are not positive whole numbers are ignored and fall back the same way. Editing needs the manage-realm role.

**Server-wide (command line or environment), used when the realm has no setting:**

    --spi-realm-restapi-extension--invites--default-client-id=account
    --spi-realm-restapi-extension--invites--default-validity-seconds=604800
    --spi-realm-restapi-extension--invites--max-validity-seconds=2592000
    --spi-realm-restapi-extension--invites--default-use-count=1
    --spi-realm-restapi-extension--invites--max-use-count=100

Server options are read at startup. Invalid or missing values fall back to the built-in default.

## How it works

The invite token is a JWT signed with the realm key, so it can't be forged, and its expiry is enforced. Opening the link (`/realms/{realm}/invites/accept?token=…`) validates the token, sets an HttpOnly, SameSite=Strict cookie (Secure over HTTPS) and redirects to the realm's registration page for the invite's client. The registration form step re-validates the cookie when the form is submitted, and spends one use only when registration succeeds. A failed submission costs nothing.

An invite is rejected when:

- the signature, type, issuer or expiry is wrong, or its timestamps are inconsistent;
- its client no longer exists or is disabled, or its redirect URI is missing;
- its use count is not a whole number between 1 and the realm's *current* maximum use count. Lowering the maximum therefore also invalidates existing invites above it;
- it was revoked, or all its uses are spent.

Revocation and usage state live in Keycloak's single-use object store. Nothing about an invite is stored otherwise, so there is no endpoint to list invites.

## Testing

    mvn test

The tests use JUnit, Mockito and AssertJ with mocked Keycloak classes. They cover the invite logic, the configuration lookup, the registration step and the endpoints, but not a running Keycloak server.
