package com.linasdev.keycloak.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.ServiceLoader;
import java.util.stream.StreamSupport;
import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import org.keycloak.authentication.FormActionFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;
import org.keycloak.services.ui.extend.UiTabProviderFactory;

class ProviderRegistrationTest {
    private static <T> boolean registered(Class<T> service, Class<? extends T> implementation) {
        return StreamSupport.stream(ServiceLoader.load(service).spliterator(), false)
                .anyMatch(provider -> provider.getClass() == implementation);
    }

    @Test
    void allProvidersAreRegisteredForServiceLoading() {
        assertThat(registered(RealmResourceProviderFactory.class, InviteResourceProviderFactory.class)).isTrue();
        assertThat(registered(FormActionFactory.class, InviteRegistrationFormActionFactory.class)).isTrue();
        assertThat(registered(UiTabProviderFactory.class, InviteSettingsTab.class)).isTrue();
    }

    @Test
    void resourceFactoryExposesTheInvitesEndpoint() {
        FakeKeycloak keycloak = new FakeKeycloak();
        InviteResourceProviderFactory factory = new InviteResourceProviderFactory();

        RealmResourceProvider provider = factory.create(keycloak.session);

        assertThat(factory.getId()).isEqualTo("invites");
        assertThat(provider.getResource()).isInstanceOf(InviteResource.class);
    }

    @Test
    void resourceFactoryReadsServerOptionsOnInit() {
        FakeKeycloak keycloak = new FakeKeycloak();
        Config.Scope scope = mock(Config.Scope.class);
        when(scope.get(InviteConfig.DEFAULT_CLIENT_ID)).thenReturn("from-cli");

        new InviteResourceProviderFactory().init(scope);

        try {
            assertThat(InviteConfig.load(keycloak.realm).defaultClientId()).isEqualTo("from-cli");
        } finally {
            FakeKeycloak.resetServerDefaults();
        }
    }

    @Test
    void formActionFactoryDescribesTheStep() {
        InviteRegistrationFormActionFactory factory = new InviteRegistrationFormActionFactory();

        assertThat(factory.getId()).isEqualTo("registration-invite-action");
        assertThat(factory.isConfigurable()).isFalse();
        assertThat(factory.isUserSetupAllowed()).isFalse();
        assertThat(factory.getConfigProperties()).isEmpty();
        assertThat(factory.getRequirementChoices()).containsExactly(Requirement.REQUIRED, Requirement.DISABLED);
        assertThat(factory.create(new FakeKeycloak().session)).isInstanceOf(InviteRegistrationFormAction.class);
    }
}
