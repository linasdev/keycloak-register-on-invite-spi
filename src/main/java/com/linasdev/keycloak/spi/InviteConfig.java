package com.linasdev.keycloak.spi;

import java.util.List;
import org.keycloak.Config;
import java.util.Map;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Invite limits. Resolution order per value: realm setting (admin console, the gear icon on the "Invite Token Validation"
 * step of the realm's registration flow), then server SPI option, then built-in default.
 */
public record InviteConfig(String defaultClientId, long defaultValiditySeconds, long maxValiditySeconds, int defaultUseCount, int maxUseCount) {
    private static final String FALLBACK_DEFAULT_CLIENT_ID = "account";
    private static final long FALLBACK_DEFAULT_VALIDITY = 7L * 24 * 3600;
    private static final long FALLBACK_MAX_VALIDITY = 30L * 24 * 3600;
    private static final int FALLBACK_DEFAULT_USE_COUNT = 1;
    private static final int FALLBACK_MAX_USE_COUNT = 100;
    private static volatile InviteConfig serverDefaults = new InviteConfig(
            FALLBACK_DEFAULT_CLIENT_ID,
            FALLBACK_DEFAULT_VALIDITY,
            FALLBACK_MAX_VALIDITY,
            FALLBACK_DEFAULT_USE_COUNT,
            FALLBACK_MAX_USE_COUNT
    );

    public static final String DEFAULT_CLIENT_ID = "default-client-id";
    public static final String DEFAULT_VALIDITY = "default-validity-seconds";
    public static final String MAX_VALIDITY = "max-validity-seconds";
    public static final String DEFAULT_USE_COUNT = "default-use-count";
    public static final String MAX_USE_COUNT = "max-use-count";
    public static final List<ProviderConfigProperty> PROPERTIES = List.of(
                new ProviderConfigProperty(
                        DEFAULT_CLIENT_ID,
                        "Default client ID",
                        "Client the user lands in after registering when the request does not specify one.",
                        ProviderConfigProperty.STRING_TYPE,
                        FALLBACK_DEFAULT_CLIENT_ID
                ),
                new ProviderConfigProperty(
                        DEFAULT_VALIDITY,
                        "Default validity (seconds)",
                        "Lifetime of an invite link when the request does not specify one.",
                        ProviderConfigProperty.INTEGER_TYPE,
                        String.valueOf(FALLBACK_DEFAULT_VALIDITY)
                ),
                new ProviderConfigProperty(
                        MAX_VALIDITY,
                        "Maximum validity (seconds)",
                        "Longest lifetime an invite link may be created with.",
                        ProviderConfigProperty.INTEGER_TYPE,
                        String.valueOf(FALLBACK_MAX_VALIDITY)
                ),
                new ProviderConfigProperty(
                        DEFAULT_USE_COUNT,
                        "Default use count",
                        "Number of registrations an invite link allows when the request does not specify one.",
                        ProviderConfigProperty.INTEGER_TYPE,
                        String.valueOf(FALLBACK_DEFAULT_USE_COUNT)
                ),
                new ProviderConfigProperty(
                        MAX_USE_COUNT,
                        "Maximum use count",
                        "Highest use count an invite link may be created with.",
                        ProviderConfigProperty.INTEGER_TYPE,
                        String.valueOf(FALLBACK_MAX_USE_COUNT)
                )
            );

    /** Reads the server-wide SPI options (--spi-realm-restapi-extension--invites--*), used when a realm has no setting. */
    public static void initServerDefaults(Config.Scope scope) {
        String defaultClientId = nonBlank(scope.get(DEFAULT_CLIENT_ID), FALLBACK_DEFAULT_CLIENT_ID);
        long maxValiditySeconds = positiveLong(scope.get(MAX_VALIDITY), FALLBACK_MAX_VALIDITY);
        long defaultValiditySeconds = Math.min(
                positiveLong(scope.get(DEFAULT_VALIDITY), FALLBACK_DEFAULT_VALIDITY),
                maxValiditySeconds
        );
        int maxUseCount = positiveInt(scope.get(MAX_USE_COUNT), FALLBACK_MAX_USE_COUNT);
        int defaultUseCount = Math.min(
                positiveInt(scope.get(DEFAULT_USE_COUNT), FALLBACK_DEFAULT_USE_COUNT),
                maxUseCount
        );

        serverDefaults = new InviteConfig(
                defaultClientId,
                defaultValiditySeconds,
                maxValiditySeconds,
                defaultUseCount,
                maxUseCount
        );
    }

    /** Reads the realm's saved settings, falling back to the server defaults for anything missing or invalid. */
    public static InviteConfig load(RealmModel realm) {
        Map<String, String> model = findStepConfig(realm);

        InviteConfig fallback = serverDefaults;
        String defaultClientId = nonBlank(model == null ? null : model.get(DEFAULT_CLIENT_ID), fallback.defaultClientId());
        long maxValiditySeconds = positiveLong(model == null ? null : model.get(MAX_VALIDITY), fallback.maxValiditySeconds());
        long defaultValiditySeconds = Math.min(
                positiveLong(model == null ? null : model.get(DEFAULT_VALIDITY), fallback.defaultValiditySeconds()),
                maxValiditySeconds
        );
        int maxUseCount = positiveInt(model == null ? null : model.get(MAX_USE_COUNT), fallback.maxUseCount());
        int defaultUseCount = Math.min(
                positiveInt(model == null ? null : model.get(DEFAULT_USE_COUNT), fallback.defaultUseCount()),
                maxUseCount
        );

        return new InviteConfig(
                defaultClientId,
                defaultValiditySeconds,
                maxValiditySeconds,
                defaultUseCount,
                maxUseCount
        );
    }

    public static String nonBlank(String value, String fallbackValue) {
        if (value == null || value.isBlank()) {
            return fallbackValue;
        }

        String trimmedValue = value.trim();
        if (trimmedValue.isBlank()) {
            return fallbackValue;
        }

        return trimmedValue;
    }

    public static long positiveLong(String value, long fallbackValue) {
        if (value == null || value.isBlank()) {
            return fallbackValue;
        }

        String trimmedValue = value.trim();
        if (trimmedValue.isBlank()) {
            return fallbackValue;
        }

        try {
            long parsedValue = Long.parseLong(trimmedValue);
            return parsedValue > 0 ? parsedValue : fallbackValue;
        } catch (RuntimeException e) {
            return fallbackValue;
        }
    }

    public static int positiveInt(String value, int fallbackValue) {
        if (value == null || value.isBlank()) {
            return fallbackValue;
        }

        String trimmedValue = value.trim();
        if (trimmedValue.isBlank()) {
            return fallbackValue;
        }

        try {
            int parsedValue = Integer.parseInt(trimmedValue);
            return parsedValue > 0 ? parsedValue : fallbackValue;
        } catch (RuntimeException e) {
            return fallbackValue;
        }
    }

    /** The saved config of the invite step in the realm's registration flow, or null if there is none. */
    private static Map<String, String> findStepConfig(RealmModel realm) {
        if (realm.getRegistrationFlow() == null) {
            return null;
        }

        AuthenticatorConfigModel config = findStepConfig(realm, realm.getRegistrationFlow().getId());
        return config == null ? null : config.getConfig();
    }

    private static AuthenticatorConfigModel findStepConfig(RealmModel realm, String flowId) {
        for (AuthenticationExecutionModel execution : realm.getAuthenticationExecutionsStream(flowId).toList()) {
            if (InviteRegistrationFormActionFactory.ID.equals(execution.getAuthenticator())) {
                return execution.getAuthenticatorConfig() == null ? null : realm.getAuthenticatorConfigById(execution.getAuthenticatorConfig());
            }

            if (execution.isAuthenticatorFlow()) {
                AuthenticatorConfigModel nested = findStepConfig(realm, execution.getFlowId());

                if (nested != null) {
                    return nested;
                }
            }
        }

        return null;
    }
}
