-- auth's tables as the 2026-04-05 release left them through ddl-auto, with
-- the constraint names, the repeated unique keys and the refreshtoken
-- sequence such a database carries, plus synthetic rows. Used by
-- AuthSchemaMigrationIT as the starting point of an upgrade.

-- Another service's Flyway history in the same schema. auth keeps its own
-- history table and must neither read nor change this one.
CREATE TABLE flyway_schema_history (
    installed_rank integer       NOT NULL,
    version        varchar(50),
    description    varchar(200)  NOT NULL,
    type           varchar(20)   NOT NULL,
    script         varchar(1000) NOT NULL,
    checksum       integer,
    installed_by   varchar(100)  NOT NULL,
    installed_on   timestamp     NOT NULL DEFAULT now(),
    execution_time integer       NOT NULL,
    success        boolean       NOT NULL,
    CONSTRAINT flyway_schema_history_pk PRIMARY KEY (installed_rank)
);
INSERT INTO flyway_schema_history (installed_rank, version, description, type, script, checksum, installed_by, execution_time, success)
VALUES (1, '1', 'other service', 'SQL', 'V1__other_service.sql', 1234, 'postgres', 10, true),
       (2, '999999999999', 'other service later', 'SQL', 'V999999999999__other_service_later.sql', 5678, 'postgres', 10, true);

CREATE TABLE user_account (
    user_id           uuid         NOT NULL,
    date_of_birth     varchar(255),
    email             varchar(255),
    first_name        varchar(255),
    gender            varchar(255),
    is_account_active boolean,
    last_name         varchar(255),
    password          varchar(255),
    phone_number      varchar(255),
    tenant_id         uuid,
    username          varchar(255),
    CONSTRAINT user_account_pkey PRIMARY KEY (user_id),
    CONSTRAINT ukcastjbvpeeus0r8lbpehiu0e4 UNIQUE (username)
);
CREATE INDEX idx_user_tenant ON user_account (tenant_id);
CREATE INDEX idx_user_username ON user_account (username);

CREATE TABLE role (
    role_id uuid         NOT NULL,
    name    varchar(255) NOT NULL,
    CONSTRAINT role_pkey PRIMARY KEY (role_id),
    CONSTRAINT role_name_unique UNIQUE (name)
);
-- Separate statements: within one CREATE TABLE, PostgreSQL merges identical
-- unique keys into one, while ddl-auto added them one at a time.
ALTER TABLE role ADD CONSTRAINT ukiubw515ff0ugtm28p8g3myt0h UNIQUE (name);

CREATE TABLE user_roles (
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    CONSTRAINT user_roles_pkey PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk10xshnvsvc4prd1ldgoh0v8oa FOREIGN KEY (user_id) REFERENCES user_account (user_id),
    CONSTRAINT fkrhfovtciq1l558cw6udg0h0d3 FOREIGN KEY (role_id) REFERENCES role (role_id)
);

CREATE TABLE user_login_data (
    id                         uuid          NOT NULL,
    confirmation_token         text,
    email_validation_status_id integer,
    hash_algorithm_id          integer,
    is_user_logged_in          boolean,
    password_recovery_token    varchar(255),
    password_salt              varchar(255),
    recovery_token_time        timestamp,
    token_expiration_time      timestamp,
    token_generation_timestamp timestamp,
    username                   varchar(255),
    user_id                    uuid          NOT NULL,
    access_token               varchar(1000),
    device_info                varchar(255),
    ip_address                 varchar(255),
    CONSTRAINT user_login_data_pkey PRIMARY KEY (id),
    CONSTRAINT fkh4egran92roapxogyl3huiw3c FOREIGN KEY (user_id) REFERENCES user_account (user_id)
);

-- user_id is unique twice, under two names: the old one-session-per-user model.
CREATE TABLE refreshtoken (
    id          bigint                   NOT NULL,
    expiry_date timestamp with time zone NOT NULL,
    ip_address  varchar(255),
    token       varchar(255)             NOT NULL,
    user_id     uuid,
    CONSTRAINT refreshtoken_pkey PRIMARY KEY (id),
    CONSTRAINT fkeuotbgooxkc843d4ah2a7ydl2 FOREIGN KEY (user_id) REFERENCES user_account (user_id),
    CONSTRAINT uk81otwtvdhcw7y3ipoijtlb1g3 UNIQUE (user_id),
    CONSTRAINT ukor156wbneyk8noo4jstv55ii3 UNIQUE (token)
);
ALTER TABLE refreshtoken ADD CONSTRAINT unique_user_token UNIQUE (user_id);
CREATE SEQUENCE refreshtoken_seq START WITH 1 INCREMENT BY 50;
SELECT setval('refreshtoken_seq', 1101, true);

-- Synthetic rows
INSERT INTO role (role_id, name) VALUES
    ('00000000-0000-4000-8000-000000000101', 'ROLE_USER'),
    ('00000000-0000-4000-8000-000000000102', 'ROLE_ADMIN'),
    ('00000000-0000-4000-8000-000000000103', 'ROLE_MANAGER'),
    ('00000000-0000-4000-8000-000000000104', 'ROLE_SUPER_ADMIN'),
    ('00000000-0000-4000-8000-000000000105', 'ROLE_TENANT_ADMIN');

INSERT INTO user_account (user_id, email, first_name, is_account_active, last_name, password, tenant_id, username) VALUES
    ('00000000-0000-4000-8000-000000000201', 'web.user@example.test', 'Web', true, 'User', 'not-a-real-hash',
     '00000000-0000-4000-8000-000000000001', 'web.user'),
    ('00000000-0000-4000-8000-000000000202', 'phone.user@example.test', 'Phone', true, 'User', 'not-a-real-hash',
     '00000000-0000-4000-8000-000000000001', 'phone.user'),
    ('00000000-0000-4000-8000-000000000203', 'idle.user@example.test', 'Idle', true, 'User', 'not-a-real-hash',
     '00000000-0000-4000-8000-000000000002', 'idle.user');

INSERT INTO user_roles (user_id, role_id) VALUES
    ('00000000-0000-4000-8000-000000000201', '00000000-0000-4000-8000-000000000101'),
    ('00000000-0000-4000-8000-000000000202', '00000000-0000-4000-8000-000000000101'),
    ('00000000-0000-4000-8000-000000000203', '00000000-0000-4000-8000-000000000102');

INSERT INTO refreshtoken (id, expiry_date, ip_address, token, user_id) VALUES
    (1012, now() + interval '7 days', '203.0.113.7', '6f1d2a8e-0000-4000-8000-000000001012',
     '00000000-0000-4000-8000-000000000201'),
    (1062, now() + interval '7 days', '203.0.113.8', '6f1d2a8e-0000-4000-8000-000000001062',
     '00000000-0000-4000-8000-000000000202');
