package com.linasdev.keycloak.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import org.keycloak.provider.ProviderConfigProperty;

class InviteConfigTest {
    @AfterEach
    void resetServerDefaults() {
        InviteConfig.initServerDefaults(scope(Map.of()));
    }

    private static Config.Scope scope(Map<String, String> values) {
        Config.Scope scope = mock(Config.Scope.class);
        when(scope.get(org.mockito.ArgumentMatchers.anyString())).thenAnswer(invocation -> values.get(invocation.<String>getArgument(0)));
        return scope;
    }

    @Test
    void nonBlankFallsBackForNullAndBlank() {
        assertThat(InviteConfig.nonBlank(null, "fallback")).isEqualTo("fallback");
        assertThat(InviteConfig.nonBlank("", "fallback")).isEqualTo("fallback");
        assertThat(InviteConfig.nonBlank("   ", "fallback")).isEqualTo("fallback");
    }

    @Test
    void nonBlankTrimsValue() {
        assertThat(InviteConfig.nonBlank("  client ", "fallback")).isEqualTo("client");
    }

    @Test
    void positiveLongParsesPositiveNumbers() {
        assertThat(InviteConfig.positiveLong("42", 7)).isEqualTo(42L);
        assertThat(InviteConfig.positiveLong(" 42 ", 7)).isEqualTo(42L);
        assertThat(InviteConfig.positiveLong("3000000000", 7)).isEqualTo(3_000_000_000L);
    }

    @Test
    void positiveLongFallsBackForInvalidInput() {
        assertThat(InviteConfig.positiveLong(null, 7)).isEqualTo(7L);
        assertThat(InviteConfig.positiveLong("", 7)).isEqualTo(7L);
        assertThat(InviteConfig.positiveLong("abc", 7)).isEqualTo(7L);
        assertThat(InviteConfig.positiveLong("1.5", 7)).isEqualTo(7L);
        assertThat(InviteConfig.positiveLong("0", 7)).isEqualTo(7L);
        assertThat(InviteConfig.positiveLong("-3", 7)).isEqualTo(7L);
    }

    @Test
    void positiveIntParsesPositiveNumbers() {
        assertThat(InviteConfig.positiveInt("5", 1)).isEqualTo(5);
        assertThat(InviteConfig.positiveInt(" 5 ", 1)).isEqualTo(5);
    }

    @Test
    void positiveIntFallsBackForInvalidInput() {
        assertThat(InviteConfig.positiveInt(null, 1)).isEqualTo(1);
        assertThat(InviteConfig.positiveInt(" ", 1)).isEqualTo(1);
        assertThat(InviteConfig.positiveInt("x", 1)).isEqualTo(1);
        assertThat(InviteConfig.positiveInt("0", 1)).isEqualTo(1);
        assertThat(InviteConfig.positiveInt("-1", 1)).isEqualTo(1);
        assertThat(InviteConfig.positiveInt("3000000000", 1)).isEqualTo(1);
    }

    @Test
    void propertiesExposeAllFiveSettingsWithMatchingTypes() {
        List<ProviderConfigProperty> properties = InviteConfig.PROPERTIES;

        assertThat(properties.stream().map(ProviderConfigProperty::getName).toList()).isEqualTo(List.of(
                        InviteConfig.DEFAULT_CLIENT_ID,
                        InviteConfig.DEFAULT_VALIDITY,
                        InviteConfig.MAX_VALIDITY,
                        InviteConfig.DEFAULT_USE_COUNT,
                        InviteConfig.MAX_USE_COUNT
                ));
        assertThat(properties.getFirst().getType()).isEqualTo(ProviderConfigProperty.STRING_TYPE);
        assertThat(properties.stream().skip(1)).extracting(ProviderConfigProperty::getType).containsOnly(ProviderConfigProperty.INTEGER_TYPE);
    }

    @Test
    void builtInDefaultsApplyWhenNothingIsConfigured() {
        FakeKeycloak keycloak = new FakeKeycloak();

        InviteConfig config = InviteConfig.load(keycloak.realm);

        assertThat(config.defaultClientId()).isEqualTo("account");
        assertThat(config.defaultValiditySeconds()).isEqualTo(7L * 24 * 3600);
        assertThat(config.maxValiditySeconds()).isEqualTo(30L * 24 * 3600);
        assertThat(config.defaultUseCount()).isEqualTo(1);
        assertThat(config.maxUseCount()).isEqualTo(100);
    }

    @Test
    void serverOptionsOverrideBuiltInDefaults() {
        FakeKeycloak keycloak = new FakeKeycloak();
        InviteConfig.initServerDefaults(scope(Map.of(
                InviteConfig.DEFAULT_CLIENT_ID, "web",
                InviteConfig.DEFAULT_VALIDITY, "600",
                InviteConfig.MAX_VALIDITY, "7200",
                InviteConfig.DEFAULT_USE_COUNT, "2",
                InviteConfig.MAX_USE_COUNT, "10"
        )));

        InviteConfig config = InviteConfig.load(keycloak.realm);

        assertThat(config).isEqualTo(new InviteConfig("web", 600, 7200, 2, 10));
    }

    @Test
    void realmSettingsOverrideServerOptions() {
        FakeKeycloak keycloak = new FakeKeycloak();
        InviteConfig.initServerDefaults(scope(Map.of(InviteConfig.DEFAULT_CLIENT_ID, "web", InviteConfig.MAX_USE_COUNT, "10")));
        keycloak.setRealmSettings(Map.of(
                InviteConfig.DEFAULT_CLIENT_ID, "mobile",
                InviteConfig.DEFAULT_VALIDITY, "60",
                InviteConfig.MAX_VALIDITY, "120",
                InviteConfig.DEFAULT_USE_COUNT, "3",
                InviteConfig.MAX_USE_COUNT, "4"
        ));

        assertThat(InviteConfig.load(keycloak.realm)).isEqualTo(new InviteConfig("mobile", 60, 120, 3, 4));
    }

    @Test
    void eachValueFallsBackIndependently() {
        FakeKeycloak keycloak = new FakeKeycloak();
        InviteConfig.initServerDefaults(scope(Map.of(InviteConfig.MAX_USE_COUNT, "10", InviteConfig.DEFAULT_CLIENT_ID, "web")));
        keycloak.setRealmSettings(Map.of(InviteConfig.MAX_VALIDITY, "120", InviteConfig.DEFAULT_USE_COUNT, "garbage"));

        InviteConfig config = InviteConfig.load(keycloak.realm);

        assertThat(config.defaultClientId()).isEqualTo("web");
        assertThat(config.maxValiditySeconds()).isEqualTo(120);
        assertThat(config.defaultUseCount()).isEqualTo(1);
        assertThat(config.maxUseCount()).isEqualTo(10);
    }

    @Test
    void defaultsAreCappedAtTheirMaximums() {
        FakeKeycloak keycloak = new FakeKeycloak();
        keycloak.setRealmSettings(Map.of(
                InviteConfig.DEFAULT_VALIDITY, "1000",
                InviteConfig.MAX_VALIDITY, "100",
                InviteConfig.DEFAULT_USE_COUNT, "50",
                InviteConfig.MAX_USE_COUNT, "5"
        ));

        InviteConfig config = InviteConfig.load(keycloak.realm);

        assertThat(config.defaultValiditySeconds()).isEqualTo(100);
        assertThat(config.defaultUseCount()).isEqualTo(5);
    }

    @Test
    void serverDefaultsAreCappedAtTheirMaximums() {
        FakeKeycloak keycloak = new FakeKeycloak();
        InviteConfig.initServerDefaults(scope(Map.of(
                InviteConfig.DEFAULT_VALIDITY, "1000",
                InviteConfig.MAX_VALIDITY, "100",
                InviteConfig.DEFAULT_USE_COUNT, "50",
                InviteConfig.MAX_USE_COUNT, "5"
        )));

        InviteConfig config = InviteConfig.load(keycloak.realm);

        assertThat(config.defaultValiditySeconds()).isEqualTo(100);
        assertThat(config.defaultUseCount()).isEqualTo(5);
    }

    @Test
    void findsTheInviteStepDirectlyInTheRegistrationFlow() {
        FakeKeycloak keycloak = new FakeKeycloak();
        keycloak.addInviteStep(FakeKeycloak.REGISTRATION_FLOW_ID, Map.of(InviteConfig.DEFAULT_CLIENT_ID, "top-level"));

        assertThat(InviteConfig.load(keycloak.realm).defaultClientId()).isEqualTo("top-level");
    }

    @Test
    void findsTheInviteStepInsideNestedSubFlows() {
        FakeKeycloak keycloak = new FakeKeycloak();
        keycloak.addSubFlow(FakeKeycloak.REGISTRATION_FLOW_ID, "level-1");
        keycloak.addSubFlow("level-1", "level-2");
        keycloak.addInviteStep("level-2", Map.of(InviteConfig.DEFAULT_CLIENT_ID, "deep"));

        assertThat(InviteConfig.load(keycloak.realm).defaultClientId()).isEqualTo("deep");
    }

    @Test
    void usesDefaultsWhenTheStepHasNoSavedConfig() {
        FakeKeycloak keycloak = new FakeKeycloak();
        keycloak.addInviteStep(FakeKeycloak.REGISTRATION_FLOW_ID, null);

        assertThat(InviteConfig.load(keycloak.realm).defaultClientId()).isEqualTo("account");
    }

    @Test
    void usesDefaultsWhenTheStepIsNotInTheRegistrationFlow() {
        FakeKeycloak keycloak = new FakeKeycloak();
        keycloak.addInviteStep("some-other-flow", Map.of(InviteConfig.DEFAULT_CLIENT_ID, "elsewhere"));

        assertThat(InviteConfig.load(keycloak.realm).defaultClientId()).isEqualTo("account");
    }

    @Test
    void configOfOtherStepsIsIgnored() {
        FakeKeycloak keycloak = new FakeKeycloak();
        keycloak.addExecution(FakeKeycloak.REGISTRATION_FLOW_ID, "some-other-step", Map.of(InviteConfig.DEFAULT_CLIENT_ID, "intruder"));

        assertThat(InviteConfig.load(keycloak.realm).defaultClientId()).isEqualTo("account");
    }

    @Test
    void usesDefaultsWhenTheRealmHasNoRegistrationFlow() {
        FakeKeycloak keycloak = new FakeKeycloak();
        when(keycloak.realm.getRegistrationFlow()).thenReturn(null);

        assertThat(InviteConfig.load(keycloak.realm).defaultClientId()).isEqualTo("account");
    }
}
