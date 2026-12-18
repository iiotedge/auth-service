package com.iotmining.services.auth.migration;

import com.iotmining.services.auth.entity.RefreshToken;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.repository.RefreshTokenRepository;
import com.iotmining.services.auth.repository.UserRepository;
import com.iotmining.services.auth.services.RefreshTokenService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.autoconfigure.flyway.FlywayAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.DataSourceTransactionManagerAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration;
import org.springframework.boot.autoconfigure.transaction.TransactionAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * auth's Flyway migrations on PostgreSQL 16, the major version production
 * runs. Each test starts from its own database and starts the persistence
 * layer with the real application.yml and a profile: Flyway migrates, then
 * Hibernate validates the entities against the result. Every test starts it
 * a second time, which must change nothing.
 */
@DisplayName("auth schema migrations on PostgreSQL 16")
class AuthSchemaMigrationIT {

    private static final String V1 = "202612180001";
    private static final String V2 = "202612180002";
    private static final String WEB_USER = "00000000-0000-4000-8000-000000000201";
    private static final String PHONE_USER = "00000000-0000-4000-8000-000000000202";
    private static final String WEB_COOKIE = "6f1d2a8e-0000-4000-8000-000000001012";
    private static final long MAX_EXISTING_ID = 1062;

    private static final String UNIQUE_KEYS = "SELECT c.relname FROM pg_index i "
            + "JOIN pg_class c ON c.oid = i.indexrelid "
            + "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0] "
            + "WHERE i.indrelid = 'refreshtoken'::regclass AND i.indisunique AND NOT i.indisprimary "
            + "AND i.indnkeyatts = 1 AND a.attname = ? ORDER BY 1";
    private static final String UNIQUE_KEYS_ON_USER_ID = UNIQUE_KEYS.replace("?", "'user_id'");

    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16-alpine");

    @Configuration
    @EntityScan("com.iotmining.services.auth.entity")
    @EnableJpaRepositories("com.iotmining.services.auth.repository")
    @ImportAutoConfiguration({
            DataSourceAutoConfiguration.class,
            DataSourceTransactionManagerAutoConfiguration.class,
            JdbcTemplateAutoConfiguration.class,
            FlywayAutoConfiguration.class,
            HibernateJpaAutoConfiguration.class,
            TransactionAutoConfiguration.class,
            JpaRepositoriesAutoConfiguration.class
    })
    @Import(RefreshTokenService.class)
    static class Persistence {
    }

    @BeforeAll
    static void startPostgres() {
        POSTGRES.start();
    }

    @AfterAll
    static void stopPostgres() {
        POSTGRES.stop();
    }

    @Test
    @DisplayName("an empty database gets the whole model from V1 and V2")
    void emptyDatabase() {
        String db = createDatabase("empty_db");
        List<String> history;
        try (ConfigurableApplicationContext context = start(db, "dev")) {
            JdbcTemplate jdbc = context.getBean(JdbcTemplate.class);
            history = history(jdbc);
            assertThat(history).containsExactly(V1 + " SQL true", V2 + " SQL true");
            assertThat(count(jdbc, "SELECT count(*) FROM pg_tables WHERE tablename = 'shedlock'")).isEqualTo(1);
            assertThat(uniqueKeysOn(jdbc, "user_id")).isEmpty();
            assertThat(uniqueKeysOn(jdbc, "token")).hasSize(1);

            User user = context.getBean(UserRepository.class).save(newUser("new.user"));
            RefreshTokenService tokens = context.getBean(RefreshTokenService.class);
            RefreshToken rotated = tokens.rotateRefreshToken(tokens.createRefreshToken(user.getUserId(), "203.0.113.9"));
            assertThat(tokens.findByToken(rotated.getToken())).isPresent();
        }
        assertSecondStartChangesNothing(db, "dev", history);
    }

    @Test
    @DisplayName("production's 2026-04-05 schema is upgraded in place, and existing browser sessions keep working")
    void productionSchema() {
        String db = createDatabase("production_2026_04_05");
        runScript(db, "migration/auth-schema-2026-04-05.sql");
        List<String> otherHistory = otherServiceHistory(db);
        assertThat(queryList(db, UNIQUE_KEYS_ON_USER_ID))
                .containsExactly("uk81otwtvdhcw7y3ipoijtlb1g3", "unique_user_token");

        List<String> history;
        try (ConfigurableApplicationContext context = start(db, "prod")) {
            JdbcTemplate jdbc = context.getBean(JdbcTemplate.class);
            history = history(jdbc);
            assertThat(history).containsExactly("0 BASELINE true", V1 + " SQL true", V2 + " SQL true");

            // G-A: only token is unique, under its original name
            assertThat(uniqueKeysOn(jdbc, "user_id")).isEmpty();
            assertThat(uniqueKeysOn(jdbc, "token")).containsExactly("ukor156wbneyk8noo4jstv55ii3");

            // existing rows: each web token its own family, not revoked, still a browser session
            assertThat(count(jdbc, "SELECT count(DISTINCT family_id) FROM refreshtoken")).isEqualTo(2);
            assertThat(count(jdbc, "SELECT count(*) FROM refreshtoken WHERE revoked OR client_type IS NOT NULL"))
                    .isZero();
            assertThat(count(jdbc, "SELECT count(*) FROM user_account WHERE failed_login_attempts <> 0")).isZero();
            assertThat(count(jdbc, "SELECT last_value FROM refreshtoken_seq")).isEqualTo(1101);

            // a browser refresh with a cookie issued before the upgrade
            RefreshTokenService tokens = context.getBean(RefreshTokenService.class);
            RefreshToken existing = tokens.findByToken(WEB_COOKIE).orElseThrow();
            assertThat(existing.getFamilyId()).isNotNull();
            RefreshToken successor = tokens.rotateRefreshToken(existing);
            assertThat(successor.getId()).isGreaterThan(MAX_EXISTING_ID);
            assertThat(successor.getFamilyId()).isEqualTo(existing.getFamilyId());

            // lockout state is stored
            UserRepository users = context.getBean(UserRepository.class);
            User user = users.findById(UUID.fromString(WEB_USER)).orElseThrow();
            Instant lockedUntil = Instant.now().plus(15, ChronoUnit.MINUTES).truncatedTo(ChronoUnit.MICROS);
            user.setFailedLoginAttempts(5);
            user.setLockedUntil(lockedUntil);
            users.save(user);
            User reloaded = users.findById(user.getUserId()).orElseThrow();
            assertThat(reloaded.getFailedLoginAttempts()).isEqualTo(5);
            assertThat(reloaded.getLockedUntil()).isEqualTo(lockedUntil);

            // a browser login while a phone is signed in (the user_id unique keys are gone)
            User phoneUser = users.findById(UUID.fromString(PHONE_USER)).orElseThrow();
            context.getBean(RefreshTokenRepository.class).save(RefreshToken.builder()
                    .user(phoneUser).token("hash-of-a-phone-token").clientType(RefreshToken.CLIENT_MOBILE)
                    .deviceId("phone-1").familyId(UUID.randomUUID())
                    .expiryDate(Instant.now().plus(30, ChronoUnit.DAYS)).build());
            tokens.createRefreshToken(phoneUser.getUserId(), "203.0.113.8");
            assertThat(count(jdbc, "SELECT count(*) FROM refreshtoken WHERE user_id = '" + PHONE_USER + "'"))
                    .isEqualTo(2);

            // the 2026-04-05 release inserts only the columns it knows
            jdbc.update("INSERT INTO user_account (user_id, username, password, tenant_id, is_account_active) "
                    + "VALUES ('00000000-0000-4000-8000-000000000299', 'old.release', 'not-a-real-hash', "
                    + "'00000000-0000-4000-8000-000000000001', true)");
            jdbc.update("INSERT INTO refreshtoken (id, expiry_date, ip_address, token, user_id) "
                    + "VALUES (nextval('refreshtoken_seq'), now() + interval '7 days', '203.0.113.10', "
                    + "'old-release-token', '00000000-0000-4000-8000-000000000299')");
            assertThat(count(jdbc, "SELECT count(*) FROM refreshtoken WHERE token = 'old-release-token' "
                    + "AND family_id IS NOT NULL AND NOT revoked")).isEqualTo(1);
        }
        assertSecondStartChangesNothing(db, "prod", history);
        assertThat(otherServiceHistory(db)).isEqualTo(otherHistory);
    }

    @Test
    @DisplayName("a unique index on user_id without a constraint is dropped too, and a sequence behind the ids moves forward")
    void standaloneUniqueIndexAndLaggingSequence() {
        String db = createDatabase("standalone_unique_index");
        runScript(db, "migration/auth-schema-2026-04-05.sql");
        execute(db, "CREATE UNIQUE INDEX refreshtoken_one_per_user ON refreshtoken (user_id)");
        assertThat(queryList(db, UNIQUE_KEYS_ON_USER_ID)).hasSize(3);
        execute(db, "SELECT setval('refreshtoken_seq', 1, false)");

        try (ConfigurableApplicationContext context = start(db, "prod")) {
            JdbcTemplate jdbc = context.getBean(JdbcTemplate.class);
            assertThat(uniqueKeysOn(jdbc, "user_id")).isEmpty();
            assertThat(uniqueKeysOn(jdbc, "token")).containsExactly("ukor156wbneyk8noo4jstv55ii3");
            // the pooled generator takes the 50 ids up to the value it draws
            assertThat(count(jdbc, "SELECT nextval('refreshtoken_seq')") - 49).isGreaterThan(MAX_EXISTING_ID);
        }
    }

    @Test
    @DisplayName("a database that ddl-auto already built from the entities is left as it is")
    void databaseBuiltFromTheEntities() {
        String db = createDatabase("entity_model");
        String cookie;
        try (ConfigurableApplicationContext context = start(db, "dev",
                "--spring.flyway.enabled=false", "--spring.jpa.hibernate.ddl-auto=create")) {
            User user = context.getBean(UserRepository.class).save(newUser("ddl.user"));
            cookie = context.getBean(RefreshTokenService.class)
                    .createRefreshToken(user.getUserId(), "203.0.113.11").getToken();
        }

        List<String> history;
        try (ConfigurableApplicationContext context = start(db, "dev")) {
            JdbcTemplate jdbc = context.getBean(JdbcTemplate.class);
            history = history(jdbc);
            assertThat(history).containsExactly("0 BASELINE true", V1 + " SQL true", V2 + " SQL true");
            assertThat(uniqueKeysOn(jdbc, "token")).hasSize(1);
            assertThat(count(jdbc, "SELECT count(*) FROM pg_tables WHERE tablename = 'shedlock'")).isEqualTo(1);
            RefreshTokenService tokens = context.getBean(RefreshTokenService.class);
            assertThat(tokens.rotateRefreshToken(tokens.findByToken(cookie).orElseThrow()).getToken()).isNotNull();
        }
        assertSecondStartChangesNothing(db, "dev", history);
    }

    @Test
    @DisplayName("no profile lets Hibernate change the schema, and no schema.sql is left")
    void noSchemaChangesOutsideFlyway() {
        String db = createDatabase("profiles");
        for (String profile : List.of("dev", "prod")) {
            try (ConfigurableApplicationContext context = start(db, profile)) {
                Environment env = context.getEnvironment();
                assertThat(env.getProperty("spring.jpa.hibernate.ddl-auto")).as(profile).isEqualTo("validate");
                assertThat(env.getProperty("spring.flyway.table")).as(profile).isEqualTo("auth_schema_history");
                assertThat(env.getProperty("spring.sql.init.mode")).as(profile).isNull();
            }
        }
        assertThat(new ClassPathResource("schema.sql").exists()).isFalse();
    }

    private static void assertSecondStartChangesNothing(String db, String profile, List<String> history) {
        try (ConfigurableApplicationContext context = start(db, profile)) {
            assertThat(history(context.getBean(JdbcTemplate.class))).isEqualTo(history);
        }
    }

    private static ConfigurableApplicationContext start(String db, String profile, String... extraArgs) {
        List<String> args = new ArrayList<>(List.of(
                "--spring.profiles.active=" + profile,
                "--spring.cloud.config.enabled=false",
                "--spring.main.banner-mode=off",
                "--spring.datasource.url=" + jdbcUrl(db),
                "--spring.datasource.username=" + POSTGRES.getUsername(),
                "--spring.datasource.password=" + POSTGRES.getPassword()));
        args.addAll(List.of(extraArgs));
        return new SpringApplicationBuilder(Persistence.class)
                .web(WebApplicationType.NONE)
                .run(args.toArray(String[]::new));
    }

    private static List<String> history(JdbcTemplate jdbc) {
        return jdbc.queryForList("SELECT version || ' ' || type || ' ' || success FROM auth_schema_history "
                + "ORDER BY installed_rank", String.class);
    }

    /** Names of the unique constraints and unique indexes of refreshtoken whose only key column is the given one. */
    private static List<String> uniqueKeysOn(JdbcTemplate jdbc, String column) {
        return jdbc.queryForList(UNIQUE_KEYS, String.class, column);
    }

    private static long count(JdbcTemplate jdbc, String sql) {
        Long value = jdbc.queryForObject(sql, Long.class);
        return value == null ? 0 : value;
    }

    private static User newUser(String username) {
        User user = new User();
        user.setUsername(username);
        user.setPassword("not-a-real-hash");
        user.setTenantId(UUID.randomUUID());
        user.setIsAccountActive(true);
        return user;
    }

    private static List<String> otherServiceHistory(String db) {
        return queryList(db, "SELECT installed_rank || ' ' || version || ' ' || checksum "
                + "FROM flyway_schema_history ORDER BY installed_rank");
    }

    private static List<String> queryList(String db, String sql) {
        List<String> rows = new ArrayList<>();
        try (Connection connection = connect(db); Statement statement = connection.createStatement();
             var result = statement.executeQuery(sql)) {
            while (result.next()) {
                rows.add(result.getString(1));
            }
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return rows;
    }

    private static String createDatabase(String name) {
        execute(null, "CREATE DATABASE " + name);
        return name;
    }

    private static void runScript(String db, String resource) {
        try (Connection connection = connect(db)) {
            ScriptUtils.executeSqlScript(connection, new ClassPathResource(resource));
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void execute(String db, String sql) {
        try (Connection connection = connect(db); Statement statement = connection.createStatement()) {
            statement.execute(sql);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Connection connect(String db) throws SQLException {
        String url = db == null ? POSTGRES.getJdbcUrl() : jdbcUrl(db);
        return DriverManager.getConnection(url, POSTGRES.getUsername(), POSTGRES.getPassword());
    }

    private static String jdbcUrl(String db) {
        return "jdbc:postgresql://" + POSTGRES.getHost() + ":" + POSTGRES.getMappedPort(5432) + "/" + db;
    }
}
