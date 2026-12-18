package com.iotmining.services.auth.services;

import com.iotmining.services.auth.entity.Role;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.repository.RoleRepository;
import com.iotmining.services.auth.repository.UserRepository;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.Logger;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configurator;
import org.apache.logging.log4j.core.config.Property;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.core.io.support.PropertiesLoaderUtils;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class LoginServiceInitializerTest {

    private static final String EMAIL = "admin@example.com";
    private static final String PASSWORD = "Seed-Password@2026";
    private static final UUID SYSTEM_TENANT_ID = new UUID(0, 0);

    @Mock
    private RoleService roleService;
    @Mock
    private RoleRepository roleRepository;
    @Mock
    private UserRepository userRepository;
    @Mock
    private PasswordEncoder passwordEncoder;

    private LoginServiceInitializer initializer;
    private CapturingAppender appender;
    private Logger logger;
    private Level previousLevel;

    @BeforeEach
    void setUp() {
        initializer = new LoginServiceInitializer(roleService, roleRepository, userRepository, passwordEncoder);
        ReflectionTestUtils.setField(initializer, "seedAdminEmail", EMAIL);
        appender = new CapturingAppender();
        appender.start();
        logger = (Logger) LogManager.getLogger(LoginServiceInitializer.class);
        previousLevel = logger.getLevel();
        Configurator.setLevel(logger, Level.INFO);
        logger.addAppender(appender);
    }

    @AfterEach
    void tearDown() {
        logger.removeAppender(appender);
        Configurator.setLevel(logger, previousLevel);
        appender.stop();
    }

    @Test
    void skipsSeedingWhenSuperAdminAlreadyExists() {
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", PASSWORD);
        when(userRepository.existsByUsername(EMAIL)).thenReturn(true);

        initializer.init();

        verify(roleService).insertRolesInAllShards(anyList());
        verify(userRepository, never()).save(any());
        assertThat(appender.warnings()).isEmpty();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t", "  \n "})
    void skipsSeedingWithAWarningWhenNoPasswordIsConfigured(String password) {
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", password);
        when(userRepository.existsByUsername(EMAIL)).thenReturn(false);

        initializer.init();

        verify(roleService).insertRolesInAllShards(anyList());
        verify(userRepository, never()).save(any());
        verifyNoInteractions(passwordEncoder, roleRepository);
        assertThat(appender.warnings()).singleElement().asString().contains("SUPER_ADMIN_PASSWORD");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t", "  \n "})
    void skipsSeedingWithAWarningWhenNoEmailIsConfigured(String email) {
        ReflectionTestUtils.setField(initializer, "seedAdminEmail", email);
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", PASSWORD);

        initializer.init();

        verify(roleService).insertRolesInAllShards(anyList());
        verifyNoInteractions(userRepository, passwordEncoder, roleRepository);
        assertThat(appender.warnings()).singleElement().asString().contains("SUPER_ADMIN_EMAIL");
        assertThat(appender.messages).noneMatch(message -> message.contains(PASSWORD));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Xy7#q", "Short@Pass1", "Fifteen-Chars@1"})
    void skipsSeedingWithAWarningWhenThePasswordIsShorterThan16Characters(String password) {
        assertThat(password.length()).isLessThan(LoginServiceInitializer.MIN_SEED_PASSWORD_LENGTH);
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", password);
        when(userRepository.existsByUsername(EMAIL)).thenReturn(false);

        initializer.init();

        verify(userRepository, never()).save(any());
        verifyNoInteractions(passwordEncoder, roleRepository);
        assertThat(appender.warnings()).singleElement().asString()
                .contains("SUPER_ADMIN_PASSWORD", "16")
                .doesNotContain(password);
    }

    @Test
    void seedsWithAPasswordOfExactly16Characters() {
        String password = "Sixteen-Chars@16";
        assertThat(password).hasSize(LoginServiceInitializer.MIN_SEED_PASSWORD_LENGTH);
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", password);
        when(userRepository.existsByUsername(EMAIL)).thenReturn(false);
        when(roleRepository.findByName("ROLE_SUPER_ADMIN")).thenReturn(Optional.of(new Role("ROLE_SUPER_ADMIN")));
        when(passwordEncoder.encode(password)).thenReturn("encoded-hash");

        initializer.init();

        verify(userRepository).save(any());
        assertThat(appender.warnings()).isEmpty();
    }

    @Test
    void skipsSeedingWhenNeitherEmailNorPasswordIsConfigured() {
        ReflectionTestUtils.setField(initializer, "seedAdminEmail", "");
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", "");

        initializer.init();

        verify(roleService).insertRolesInAllShards(anyList());
        verifyNoInteractions(userRepository, passwordEncoder, roleRepository);
        assertThat(appender.warnings()).singleElement().asString().contains("SUPER_ADMIN_EMAIL");
    }

    @Test
    void seedsSuperAdminWhenEmailAndPasswordAreConfigured() {
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", PASSWORD);
        when(userRepository.existsByUsername(EMAIL)).thenReturn(false);
        Role superAdmin = new Role("ROLE_SUPER_ADMIN");
        when(roleRepository.findByName("ROLE_SUPER_ADMIN")).thenReturn(Optional.of(superAdmin));
        when(passwordEncoder.encode(PASSWORD)).thenReturn("encoded-hash");

        initializer.init();

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        User saved = captor.getValue();
        assertThat(saved.getUsername()).isEqualTo(EMAIL);
        assertThat(saved.getEmail()).isEqualTo(EMAIL);
        assertThat(saved.getPassword()).isEqualTo("encoded-hash");
        assertThat(saved.getRoles()).containsExactly(superAdmin);
        assertThat(saved.getTenantId()).isEqualTo(SYSTEM_TENANT_ID);
        assertThat(saved.getIsAccountActive()).isTrue();
        assertThat(appender.warnings()).isEmpty();
        assertThat(appender.messages).isNotEmpty().noneMatch(message -> message.contains(PASSWORD));
    }

    @Test
    void throwsWhenSuperAdminRoleIsMissing() {
        ReflectionTestUtils.setField(initializer, "seedAdminPassword", PASSWORD);
        when(userRepository.existsByUsername(EMAIL)).thenReturn(false);
        when(roleRepository.findByName("ROLE_SUPER_ADMIN")).thenReturn(Optional.empty());

        assertThatThrownBy(initializer::init).isInstanceOf(RuntimeException.class);
        verify(userRepository, never()).save(any());
    }

    @Test
    void hasNoSeedDefaultsInCode() throws NoSuchFieldException {
        assertThat(LoginServiceInitializer.class.getDeclaredField("seedAdminEmail").getAnnotation(Value.class).value())
                .isEqualTo("${admin.seed.email:}");
        assertThat(LoginServiceInitializer.class.getDeclaredField("seedAdminPassword").getAnnotation(Value.class).value())
                .isEqualTo("${admin.seed.password:}");
    }

    /**
     * Every configuration file either leaves the seed account out or reads it
     * from the environment with an empty default. The assertion messages name
     * the file only, never the value found.
     */
    @Test
    void noConfigurationFileShipsSeedDefaults() throws IOException {
        List<Resource> files = new ArrayList<>();
        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
        for (String name : List.of("application*", "bootstrap*", "auth-*")) {
            for (String extension : List.of(".yml", ".yaml", ".properties")) {
                files.addAll(List.of(resolver.getResources("classpath*:" + name + extension)));
            }
        }
        assertThat(files).extracting(Resource::getFilename)
                .contains("application.yml", "application-dev.yml", "application-prod.yml");

        for (Resource file : files) {
            Properties properties;
            if (file.getFilename() != null && file.getFilename().endsWith(".properties")) {
                properties = PropertiesLoaderUtils.loadProperties(file);
            } else {
                YamlPropertiesFactoryBean yaml = new YamlPropertiesFactoryBean();
                yaml.setResources(file);
                properties = yaml.getObject();
            }
            String email = properties.getProperty("admin.seed.email");
            String password = properties.getProperty("admin.seed.password");
            assertThat(email == null || email.equals("${SUPER_ADMIN_EMAIL:}"))
                    .as("admin.seed.email in %s is unset or ${SUPER_ADMIN_EMAIL:}", file.getDescription())
                    .isTrue();
            assertThat(password == null || password.equals("${SUPER_ADMIN_PASSWORD:}"))
                    .as("admin.seed.password in %s is unset or ${SUPER_ADMIN_PASSWORD:}", file.getDescription())
                    .isTrue();
        }
    }

    private static class CapturingAppender extends AbstractAppender {
        private final List<String> messages = new CopyOnWriteArrayList<>();
        private final List<String> warnings = new CopyOnWriteArrayList<>();

        CapturingAppender() {
            super("seed-capture", null, null, true, Property.EMPTY_ARRAY);
        }

        @Override
        public void append(LogEvent event) {
            String message = event.getMessage().getFormattedMessage();
            messages.add(message);
            if (event.getLevel().isMoreSpecificThan(Level.WARN)) {
                warnings.add(message);
            }
        }

        List<String> warnings() {
            return warnings;
        }
    }
}
