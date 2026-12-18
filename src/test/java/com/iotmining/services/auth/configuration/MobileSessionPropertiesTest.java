package com.iotmining.services.auth.configuration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.validation.ValidationAutoConfiguration;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Clock;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Mobile session settings")
class MobileSessionPropertiesTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ValidationAutoConfiguration.class))
            .withUserConfiguration(MobileSessionConfig.class)
            .withInitializer(context -> {
                try {
                    new YamlPropertySourceLoader().load("application.yml", new ClassPathResource("application.yml"))
                            .forEach(context.getEnvironment().getPropertySources()::addLast);
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });

    @Test
    @DisplayName("default to 30 days, 30 seconds, 10 devices, and 10 refreshes per session and 300 unknown tokens per address")
    void defaults() {
        runner.run(context -> {
            assertThat(context.getBean(MobileSessionProperties.class))
                    .isEqualTo(new MobileSessionProperties(2_592_000_000L, 30_000L, 10, 10, 300));
            assertThat(context).hasSingleBean(Clock.class);
        });
    }

    @Test
    @DisplayName("can be set through the environment")
    void environment() {
        runner.withPropertyValues(
                        "MOBILE_REFRESH_TTL_MS=1000", "MOBILE_REFRESH_GRACE_MS=0", "MOBILE_MAX_DEVICES=1",
                        "MOBILE_REFRESH_LIMIT_PER_SESSION=2", "MOBILE_UNKNOWN_TOKEN_LIMIT_PER_IP=3")
                .run(context -> assertThat(context.getBean(MobileSessionProperties.class))
                        .isEqualTo(new MobileSessionProperties(1000L, 0L, 1, 2, 3)));
    }

    @Test
    @DisplayName("stop the start when they make no sense")
    void invalid() {
        runner.withPropertyValues("MOBILE_MAX_DEVICES=0")
                .run(context -> assertThat(context).hasFailed());
    }
}
