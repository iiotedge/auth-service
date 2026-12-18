-- Brings auth's tables from the 2026-04-05 shape (V202612180001) up to the
-- entity model. Idempotent: every step checks what exists first, so it also
-- succeeds on a database that ddl-auto already built from newer code.
--
-- Rollback compatibility: each NOT NULL column keeps its default, so an older
-- release that does not know the column can still insert rows. Nothing here
-- has to be undone when an older release is started again.

SET LOCAL lock_timeout = '5s';

-- user_account: login lockout and opt-in MFA.
-- A constant default fills the existing rows in the same statement, without a
-- table rewrite. mfa_enabled stays nullable: null means MFA is off.
ALTER TABLE user_account ADD COLUMN IF NOT EXISTS failed_login_attempts integer NOT NULL DEFAULT 0;
ALTER TABLE user_account ALTER COLUMN failed_login_attempts SET DEFAULT 0;
ALTER TABLE user_account ADD COLUMN IF NOT EXISTS locked_until timestamp(6) with time zone;
ALTER TABLE user_account ADD COLUMN IF NOT EXISTS mfa_enabled boolean;
CREATE INDEX IF NOT EXISTS idx_user_tenant ON user_account (tenant_id);
CREATE INDEX IF NOT EXISTS idx_user_username ON user_account (username);

-- refreshtoken: rotation families, revocation, and mobile sessions.
-- Each existing browser token becomes its own family. Existing rows keep
-- client_type null, which marks them as browser sessions.
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS family_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE refreshtoken ALTER COLUMN family_id SET DEFAULT gen_random_uuid();
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS revoked boolean NOT NULL DEFAULT false;
ALTER TABLE refreshtoken ALTER COLUMN revoked SET DEFAULT false;
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS revoked_at timestamp(6) with time zone;
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS client_type varchar(16);
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS device_id varchar(64);
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS rotated_at timestamp(6) with time zone;
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS parent_id bigint;
ALTER TABLE refreshtoken ADD COLUMN IF NOT EXISTS superseded_at timestamp(6) with time zone;
CREATE INDEX IF NOT EXISTS idx_refreshtoken_user_client_device ON refreshtoken (user_id, client_type, device_id);

-- Unique keys of refreshtoken, found by column rather than by name, because
-- the names differ between databases:
-- * token must be unique; added only when no unique key on token alone exists.
-- * user_id must not be unique: a user holds a browser session and phone
--   sessions at the same time, and a rotated token coexists with its
--   successor. Every unique constraint or unique index on user_id alone is
--   dropped. Unique keys over several columns are kept.
DO $keys$
DECLARE
    tbl       regclass := to_regclass('refreshtoken');
    token_att smallint;
    user_att  smallint;
    k         record;
BEGIN
    SELECT attnum INTO token_att FROM pg_attribute
     WHERE attrelid = tbl AND attname = 'token' AND NOT attisdropped;
    SELECT attnum INTO user_att FROM pg_attribute
     WHERE attrelid = tbl AND attname = 'user_id' AND NOT attisdropped;

    IF NOT EXISTS (SELECT 1 FROM pg_index i
                    WHERE i.indrelid = tbl AND i.indisunique AND i.indnkeyatts = 1
                      AND i.indkey[0] = token_att AND i.indexprs IS NULL AND i.indpred IS NULL) THEN
        RAISE NOTICE 'refreshtoken: adding unique key on token';
        ALTER TABLE refreshtoken ADD CONSTRAINT uk_refreshtoken_token UNIQUE (token);
    END IF;

    FOR k IN SELECT c.conname FROM pg_constraint c
              WHERE c.conrelid = tbl AND c.contype = 'u' AND c.conkey = ARRAY[user_att]
    LOOP
        RAISE NOTICE 'refreshtoken: dropping unique constraint % on user_id', k.conname;
        EXECUTE format('ALTER TABLE refreshtoken DROP CONSTRAINT %I', k.conname);
    END LOOP;

    FOR k IN SELECT i.indexrelid::regclass::text AS name FROM pg_index i
              WHERE i.indrelid = tbl AND i.indisunique AND NOT i.indisprimary
                AND i.indnkeyatts = 1 AND i.indkey[0] = user_att AND i.indexprs IS NULL
                AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = i.indexrelid)
    LOOP
        RAISE NOTICE 'refreshtoken: dropping unique index % on user_id', k.name;
        EXECUTE format('DROP INDEX %s', k.name);
    END LOOP;
END
$keys$;

-- Id sequence of refreshtoken (the entity's generator: refreshtoken_seq,
-- allocation size 50). Created when missing. Hibernate's pooled optimizer
-- hands out the 50 ids up to each value it draws, so the next value drawn
-- must be at least max(id) + 50; the sequence is never moved backwards.
CREATE SEQUENCE IF NOT EXISTS refreshtoken_seq START WITH 1 INCREMENT BY 50;

DO $seq$
DECLARE
    max_id    bigint;
    last_val  bigint;
    called    boolean;
    increment bigint;
BEGIN
    SELECT s.increment_by INTO increment FROM pg_sequences s
     WHERE s.schemaname = current_schema() AND s.sequencename = 'refreshtoken_seq';
    IF increment IS DISTINCT FROM 50 THEN
        ALTER SEQUENCE refreshtoken_seq INCREMENT BY 50;
    END IF;

    SELECT coalesce(max(id), 0) INTO max_id FROM refreshtoken;
    SELECT last_value, is_called INTO last_val, called FROM refreshtoken_seq;
    IF max_id > 0 AND (CASE WHEN called THEN last_val + 50 ELSE last_val END) < max_id + 50 THEN
        RAISE NOTICE 'refreshtoken_seq: moving the next value to %', max_id + 50;
        PERFORM setval('refreshtoken_seq', max_id + 50, false);
    END IF;
END
$seq$;

-- ShedLock's lock table (SchedulerLockConfig); previously created by schema.sql.
CREATE TABLE IF NOT EXISTS shedlock (
    name       varchar(64)  NOT NULL,
    lock_until timestamp    NOT NULL,
    locked_at  timestamp    NOT NULL,
    locked_by  varchar(255) NOT NULL,
    PRIMARY KEY (name)
);
