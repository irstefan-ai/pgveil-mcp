-- Standalone PostgreSQL Staging Anonymization Template (Pure SQL + pgcrypto)
-- Usage:
--   psql "$STAGING_DATABASE_URL" -v ON_ERROR_STOP=1 -v mask_salt="$MASK_SALT" -f anonymize_staging.sql

\if :{?mask_salt}
\else
  \echo 'ERROR: Pass -v mask_salt="<random-32-char-secret>" to psql'
  \quit 1
\endif

BEGIN;

-- 1. Production safety guard: refuse to run if database or app setting is marked as production
DO $$
BEGIN
  IF current_database() IN ('prod', 'production', 'main_prod')
     OR current_setting('app.environment', true) = 'production' THEN
    RAISE EXCEPTION 'ABORTED: Refusing to run anonymization against a production database (%)', current_database();
  END IF;
END $$;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Pass ephemeral salt into session-local GUC (never persisted on disk after transaction commits)
SELECT set_config('app.mask_salt', :'mask_salt', true);

-- Helper 1: Deterministic Unique Email
CREATE OR REPLACE FUNCTION pg_temp.mask_email(raw_email text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN raw_email IS NULL OR raw_email = '' THEN raw_email
    ELSE 'user_' || substr(encode(hmac(lower(raw_email), current_setting('app.mask_salt'), 'sha256'), 'hex'), 1, 16) || '@example.test'
  END;
$$;

-- Helper 2: Deterministic Valid E.164 Phone (+1555XXXXXXX)
CREATE OR REPLACE FUNCTION pg_temp.mask_phone(raw_phone text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN raw_phone IS NULL OR raw_phone = '' THEN raw_phone
    ELSE '+1555' || lpad(abs(('x' || substr(encode(hmac(raw_phone, current_setting('app.mask_salt'), 'sha256'), 'hex'), 1, 7))::bit(28)::int % 10000000)::text, 7, '0')
  END;
$$;

-- Helper 3: Deterministic Luhn-Valid 16-digit Test Card PAN (4111-XXXX-XXXX-XXXL)
CREATE OR REPLACE FUNCTION pg_temp.mask_luhn_pan(raw_pan text) RETURNS text
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
  digits text;
  base15 text;
  s int := 0;
  d int;
  i int;
  check_digit int;
BEGIN
  IF raw_pan IS NULL OR raw_pan = '' THEN RETURN raw_pan; END IF;
  digits := translate(encode(hmac(raw_pan, current_setting('app.mask_salt'), 'sha256'), 'hex'), 'abcdef', '123456');
  base15 := '4111' || substr(digits, 1, 11);
  FOR i IN 1..15 LOOP
    d := substr(base15, 16 - i, 1)::int;
    IF i % 2 = 1 THEN
      d := d * 2;
      IF d > 9 THEN d := d - 9; END IF;
    END IF;
    s := s + d;
  END LOOP;
  check_digit := (10 - (s % 10)) % 10;
  RETURN base15 || check_digit::text;
END $$;

-- Helper 4: Deterministic ISO-13616 Mod-97 Valid IBAN (DE + check + 18 digits)
CREATE OR REPLACE FUNCTION pg_temp.mask_iban(raw_iban text) RETURNS text
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
  digits text;
  bban text;
  rearranged numeric;
  chk int;
BEGIN
  IF raw_iban IS NULL OR raw_iban = '' THEN RETURN raw_iban; END IF;
  digits := translate(encode(hmac(raw_iban, current_setting('app.mask_salt'), 'sha256'), 'hex'), 'abcdef', '012345');
  bban := substr(digits, 1, 18);
  -- 'DE00' -> D=13, E=14 -> '131400'
  rearranged := (bban || '131400')::numeric;
  chk := 98 - (rearranged % 97)::int;
  RETURN 'DE' || lpad(chk::text, 2, '0') || bban;
END $$;

-- Example Table Masking (adapt to discovered repository schema):
-- UPDATE public.users
-- SET
--   email         = pg_temp.mask_email(email),
--   full_name     = 'Staging User ' || substr(encode(hmac(id::text, current_setting('app.mask_salt'), 'sha256'), 'hex'), 1, 6),
--   phone         = pg_temp.mask_phone(phone),
--   password_hash = '$2a$12$000000000000000000000uLockedStagingAccountHash0000000',
--   profile_json  = (COALESCE(profile_json, '{}'::jsonb) - 'tax_id' - 'ip_address')
--                   || jsonb_build_object('phone', '[REDACTED]');

COMMIT;
