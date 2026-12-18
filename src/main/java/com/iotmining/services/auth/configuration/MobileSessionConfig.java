package com.iotmining.services.auth.configuration;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;

@Configuration
@EnableConfigurationProperties({MobileSessionProperties.class, PushCleanupProperties.class})
public class MobileSessionConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
