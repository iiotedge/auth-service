package com.iotmining.services.auth.repository;

import com.iotmining.services.auth.entity.RefreshToken;
import com.iotmining.services.auth.entity.User;
import com.iotmining.services.auth.services.RefreshTokenService;
import com.iotmining.services.auth.support.PersistenceTestConfig;
import com.iotmining.services.auth.support.TestDataFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Starting on a refreshtoken table without the mobile columns")
class RefreshTokenSchemaUpdateTest {

    private static final List<String> MOBILE_COLUMNS = List.of(
            "client_type", "device_id", "rotated_at", "parent_id", "superseded_at");

    @Test
    @DisplayName("adds the columns and the index, and keeps existing sessions as browser sessions")
    void addsColumns() {
        String cookie;
        try (ConfigurableApplicationContext context = start()) {
            User user = TestDataFactory.user("john.doe");
            user.setUserId(null);
            user = context.getBean(UserRepository.class).save(user);
            cookie = context.getBean(RefreshTokenService.class)
                    .createRefreshToken(user.getUserId(), "203.0.113.7").getToken();

            JdbcTemplate jdbc = context.getBean(JdbcTemplate.class);
            jdbc.execute("DROP INDEX idx_refreshtoken_user_client_device");
            MOBILE_COLUMNS.forEach(column -> jdbc.execute("ALTER TABLE refreshtoken DROP COLUMN " + column));
            assertThat(nullableMobileColumns(jdbc)).isEmpty();
        }

        try (ConfigurableApplicationContext context = start()) {
            JdbcTemplate jdbc = context.getBean(JdbcTemplate.class);
            assertThat(nullableMobileColumns(jdbc)).containsExactlyInAnyOrderElementsOf(MOBILE_COLUMNS);
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM information_schema.indexes "
                    + "WHERE index_name = 'idx_refreshtoken_user_client_device'", Integer.class)).isEqualTo(1);

            RefreshTokenService service = context.getBean(RefreshTokenService.class);
            RefreshToken existing = service.findByToken(cookie).orElseThrow();
            assertThat(existing.getClientType()).isNull();
            RefreshToken successor = service.rotateRefreshToken(existing);
            assertThat(service.findByToken(successor.getToken())).isPresent();
        }
    }

    private static List<String> nullableMobileColumns(JdbcTemplate jdbc) {
        return jdbc.queryForList("SELECT column_name FROM information_schema.columns "
                + "WHERE table_name = 'refreshtoken' AND is_nullable = 'YES' "
                + "AND column_name IN ('" + String.join("', '", MOBILE_COLUMNS) + "')", String.class);
    }

    private static ConfigurableApplicationContext start() {
        return new SpringApplicationBuilder(PersistenceTestConfig.class, RefreshTokenService.class)
                .web(WebApplicationType.NONE)
                .properties("spring.config.name=auth-persistence-test")
                .run("--spring.datasource.url=jdbc:h2:mem:schema-update;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;"
                                + "DB_CLOSE_DELAY=-1",
                        "--spring.datasource.username=sa",
                        "--spring.datasource.password=",
                        "--spring.jpa.hibernate.ddl-auto=update");
    }
}
