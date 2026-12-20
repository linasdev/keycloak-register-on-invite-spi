package com.linasdev.keycloak.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.HashMap;
import java.util.Map;
import org.assertj.core.api.AbstractThrowableAssert;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;

class InviteSettingsTabTest {
    private final InviteSettingsTab tab = new InviteSettingsTab();
    private FakeKeycloak keycloak;

    @BeforeEach
    void setUp() {
        keycloak = new FakeKeycloak();
        keycloak.addClient("account", true);
    }

    private static Map<String, String> validValues() {
        Map<String, String> values = new HashMap<>();
        values.put(InviteConfig.DEFAULT_CLIENT_ID, "account");
        values.put(InviteConfig.DEFAULT_VALIDITY, "3600");
        values.put(InviteConfig.MAX_VALIDITY, "86400");
        values.put(InviteConfig.DEFAULT_USE_COUNT, "1");
        values.put(InviteConfig.MAX_USE_COUNT, "10");
        return values;
    }

    private ComponentModel model(Map<String, String> values) {
        ComponentModel model = new ComponentModel();
        values.forEach((key, value) -> {
            if (value != null) {
                model.put(key, value);
            }
        });
        return model;
    }

    private void validate(Map<String, String> values) {
        tab.validateConfiguration(keycloak.session, keycloak.realm, model(values));
    }

    private AbstractThrowableAssert<?, ? extends Throwable> assertRejected(String key, String value) {
        Map<String, String> values = validValues();
        values.put(key, value);
        return assertThatThrownBy(() -> validate(values)).isInstanceOf(ComponentValidationException.class);
    }

    @Test
    void describesItselfAsARealmSettingsTab() {
        assertThat(tab.getId()).isEqualTo(InviteSettingsTab.ID);
        assertThat(tab.getPath()).isEqualTo("/:realm/realm-settings/:tab");
        assertThat(tab.getParams()).isEqualTo(Map.of("tab", "register-on-invite"));
        assertThat(tab.getConfigProperties()).isEqualTo(InviteConfig.PROPERTIES);
    }

    @Test
    void acceptsValidSettings() {
        assertThatCode(() -> validate(validValues())).doesNotThrowAnyException();
    }

    @Test
    void acceptsDefaultsEqualToMaximums() {
        Map<String, String> values = validValues();
        values.put(InviteConfig.DEFAULT_VALIDITY, "86400");
        values.put(InviteConfig.DEFAULT_USE_COUNT, "10");

        assertThatCode(() -> validate(values)).doesNotThrowAnyException();
    }

    @Test
    void trimsWhitespaceAroundNumbersAndClientId() {
        Map<String, String> values = validValues();
        values.put(InviteConfig.DEFAULT_CLIENT_ID, "  account  ");
        values.put(InviteConfig.MAX_USE_COUNT, " 10 ");

        assertThatCode(() -> validate(values)).doesNotThrowAnyException();
    }

    @Test
    void rejectsMissingAndBlankClientId() {
        assertRejected(InviteConfig.DEFAULT_CLIENT_ID, null);
        assertRejected(InviteConfig.DEFAULT_CLIENT_ID, "");
        assertRejected(InviteConfig.DEFAULT_CLIENT_ID, "   ");
    }

    @Test
    void rejectsUnknownClient() {
        assertRejected(InviteConfig.DEFAULT_CLIENT_ID, "does-not-exist").hasMessageContaining("existing client");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abc", "0", "-5", "1.5", " "})
    void rejectsInvalidValidityValues(String value) {
        assertRejected(InviteConfig.DEFAULT_VALIDITY, value);
        assertRejected(InviteConfig.MAX_VALIDITY, value);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "abc", "0", "-5", "1.5", "3000000000"})
    void rejectsInvalidUseCountValues(String value) {
        assertRejected(InviteConfig.DEFAULT_USE_COUNT, value);
        assertRejected(InviteConfig.MAX_USE_COUNT, value);
    }

    @Test
    void rejectsMissingNumbers() {
        assertRejected(InviteConfig.DEFAULT_VALIDITY, null);
        assertRejected(InviteConfig.MAX_VALIDITY, null);
        assertRejected(InviteConfig.DEFAULT_USE_COUNT, null);
        assertRejected(InviteConfig.MAX_USE_COUNT, null);
    }

    @Test
    void rejectsDefaultValidityAboveMaximum() {
        Map<String, String> values = validValues();
        values.put(InviteConfig.DEFAULT_VALIDITY, "90000");

        assertThatThrownBy(() -> validate(values))
                .isInstanceOf(ComponentValidationException.class)
                .hasMessageContaining("validity");
    }

    @Test
    void rejectsDefaultUseCountAboveMaximum() {
        Map<String, String> values = validValues();
        values.put(InviteConfig.DEFAULT_USE_COUNT, "11");

        assertThatThrownBy(() -> validate(values))
                .isInstanceOf(ComponentValidationException.class)
                .hasMessageContaining("use count");
    }
}
