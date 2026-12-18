-- Baseline: auth's five tables as the 2026-04-05 release created them through
-- ddl-auto (column types, nullability, primary, unique and foreign keys).
--
-- Every statement is IF NOT EXISTS: on a database where that release already
-- ran, this migration changes nothing; on an empty database it creates the
-- tables, and V202612180002 then brings them up to the entity model.
--
-- Not reproduced: the extra unique constraints on refreshtoken(user_id) and
-- the second unique constraint on role(name) that some databases carry.
-- V202612180002 drops any unique key on refreshtoken(user_id).
--
-- The id sequence of refreshtoken is created in V202612180002, where it can
-- start above the ids already present.

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS user_account (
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

CREATE TABLE IF NOT EXISTS role (
    role_id uuid         NOT NULL,
    name    varchar(255) NOT NULL,
    CONSTRAINT role_pkey PRIMARY KEY (role_id),
    CONSTRAINT role_name_unique UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    CONSTRAINT user_roles_pkey PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk10xshnvsvc4prd1ldgoh0v8oa FOREIGN KEY (user_id) REFERENCES user_account (user_id),
    CONSTRAINT fkrhfovtciq1l558cw6udg0h0d3 FOREIGN KEY (role_id) REFERENCES role (role_id)
);

-- Columns from confirmation_token to username are no longer mapped by the
-- entity; they stay nullable until a later migration removes them.
CREATE TABLE IF NOT EXISTS user_login_data (
    id                         uuid          NOT NULL,
    confirmation_token         text,
    email_validation_status_id integer,
    hash_algorithm_id          integer,
    is_user_logged_in          boolean,
    password_recovery_token    varchar(255),
    password_salt              varchar(255),
    recovery_token_time        timestamp(6),
    token_expiration_time      timestamp(6),
    token_generation_timestamp timestamp(6),
    username                   varchar(255),
    user_id                    uuid          NOT NULL,
    access_token               varchar(1000),
    device_info                varchar(255),
    ip_address                 varchar(255),
    CONSTRAINT user_login_data_pkey PRIMARY KEY (id),
    CONSTRAINT fkh4egran92roapxogyl3huiw3c FOREIGN KEY (user_id) REFERENCES user_account (user_id)
);

CREATE TABLE IF NOT EXISTS refreshtoken (
    id          bigint                      NOT NULL,
    expiry_date timestamp(6) with time zone NOT NULL,
    ip_address  varchar(255),
    token       varchar(255)                NOT NULL,
    user_id     uuid,
    CONSTRAINT refreshtoken_pkey PRIMARY KEY (id),
    CONSTRAINT ukor156wbneyk8noo4jstv55ii3 UNIQUE (token),
    CONSTRAINT fkeuotbgooxkc843d4ah2a7ydl2 FOREIGN KEY (user_id) REFERENCES user_account (user_id)
);
