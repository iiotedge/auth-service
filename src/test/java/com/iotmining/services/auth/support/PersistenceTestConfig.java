package com.iotmining.services.auth.support;

import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.DataSourceTransactionManagerAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration;
import org.springframework.boot.autoconfigure.transaction.TransactionAutoConfiguration;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * Entities, repositories and transactions only - no web server, Redis,
 * Eureka or config server. Tests add the services they exercise.
 *
 * <p>Runs on in-memory H2 unless {@code AUTH_TEST_DATASOURCE_URL} (with
 * {@code AUTH_TEST_DATASOURCE_USERNAME} / {@code _PASSWORD}) names another
 * database. The schema is dropped and recreated, so only ever point it at a
 * throwaway one:</p>
 *
 * <pre>
 * docker run -d --rm --name auth-test-db -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:17
 * AUTH_TEST_DATASOURCE_URL=jdbc:postgresql://127.0.0.1:55432/postgres \
 * AUTH_TEST_DATASOURCE_USERNAME=postgres AUTH_TEST_DATASOURCE_PASSWORD=test mvn test
 * </pre>
 */
@Configuration
@EntityScan("com.iotmining.services.auth.entity")
@EnableJpaRepositories("com.iotmining.services.auth.repository")
@ImportAutoConfiguration({
        DataSourceAutoConfiguration.class,
        DataSourceTransactionManagerAutoConfiguration.class,
        JdbcTemplateAutoConfiguration.class,
        HibernateJpaAutoConfiguration.class,
        TransactionAutoConfiguration.class,
        JpaRepositoriesAutoConfiguration.class
})
public class PersistenceTestConfig {
}
