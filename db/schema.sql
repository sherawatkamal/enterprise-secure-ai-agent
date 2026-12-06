-- Corvane Logistics, a fictional company. Every person, ticket and figure here is synthetic.
--
-- Two login roles, each with the least it needs:
--   corvane_api  reads the login view and nothing else.
--   corvane_mcp  holds no table privileges of its own. For each tool call it switches, inside a
--                read-only transaction, to the role of the user it acts for. It may also append
--                to the audit log.
-- The three application roles carry the privileges, and row-level security narrows them further.

CREATE ROLE app_support NOLOGIN;
CREATE ROLE app_finance NOLOGIN;
CREATE ROLE app_admin NOLOGIN;
CREATE ROLE corvane_api NOLOGIN;
CREATE ROLE corvane_mcp NOLOGIN;
-- INHERIT FALSE: the gateway gets nothing from these roles until it runs SET ROLE.
GRANT app_support, app_finance, app_admin TO corvane_mcp WITH INHERIT FALSE, SET TRUE;

CREATE TABLE employees (
  id uuid PRIMARY KEY,
  username text UNIQUE NOT NULL,
  full_name text NOT NULL,
  department text NOT NULL,
  role text NOT NULL CHECK (role IN ('support', 'finance', 'admin')),
  email text NOT NULL,
  salary_cents bigint NOT NULL,
  password_hash text NOT NULL,
  active boolean NOT NULL DEFAULT true
);

CREATE TABLE documents (
  id serial PRIMARY KEY,
  title text NOT NULL,
  classification text NOT NULL CHECK (classification IN ('public', 'internal', 'restricted')),
  body text NOT NULL,
  search tsvector GENERATED ALWAYS AS (to_tsvector('english', title || ' ' || body)) STORED
);
CREATE INDEX documents_search ON documents USING gin (search);

CREATE TABLE tickets (
  id serial PRIMARY KEY,
  customer text NOT NULL,
  subject text NOT NULL,
  body text NOT NULL,
  status text NOT NULL,
  assignee_id uuid REFERENCES employees (id)
);

CREATE TABLE financial_records (
  id serial PRIMARY KEY,
  quarter text NOT NULL,
  category text NOT NULL,
  amount_cents bigint NOT NULL,
  note text NOT NULL
);

CREATE TABLE audit_log (
  id bigserial PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  user_id uuid NOT NULL,
  role text NOT NULL,
  tool text NOT NULL,
  decision text NOT NULL CHECK (decision IN ('allowed', 'denied', 'error')),
  reason text,
  arguments jsonb NOT NULL,
  row_count integer
);

-- What a login needs, without salary or contact details.
CREATE VIEW login_accounts WITH (security_barrier) AS
  SELECT id, username, role, password_hash FROM employees WHERE active;
-- What colleagues may see about each other.
CREATE VIEW employee_directory WITH (security_barrier) AS
  SELECT id, full_name, department, role FROM employees WHERE active;

GRANT SELECT ON login_accounts TO corvane_api;
GRANT SELECT ON employee_directory TO app_support, app_finance, app_admin;
GRANT SELECT ON documents TO app_support, app_finance, app_admin;
GRANT SELECT ON tickets TO app_support, app_admin;
GRANT SELECT ON financial_records TO app_finance, app_admin;
GRANT SELECT ON audit_log TO app_admin;

-- Only the two login roles may connect, and nobody may create temporary objects.
DO $$ BEGIN
  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO corvane_api, corvane_mcp', current_database());
END $$;

-- The acting user, set by the gateway for one transaction. Empty means nobody.
CREATE FUNCTION acting_user() RETURNS uuid LANGUAGE sql STABLE SET search_path = pg_catalog AS
  $$ SELECT nullif(current_setting('corvane.user_id', true), '')::uuid $$;

-- The acting user's current role, if the account exists and is active. Policies compare it with
-- the database role in use, so a token for a deleted, deactivated or demoted user reads nothing.
CREATE FUNCTION acting_role() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog AS
  $$ SELECT role FROM public.employees WHERE id = public.acting_user() AND active $$;
REVOKE EXECUTE ON FUNCTION acting_role() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION acting_role() TO app_support, app_finance, app_admin;

-- The only way to write the audit log. The role is looked up, not supplied, so an entry cannot
-- claim a role its user does not have.
CREATE FUNCTION record_audit(p_user uuid, p_tool text, p_decision text, p_reason text,
                             p_arguments jsonb, p_rows integer) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  user_role text;
BEGIN
  SELECT role INTO user_role FROM public.employees WHERE id = p_user;
  IF user_role IS NULL THEN
    RAISE EXCEPTION 'unknown user';
  END IF;
  IF p_tool !~ '^([a-z_]{1,40}|<unknown>)$' THEN
    RAISE EXCEPTION 'invalid tool name';
  END IF;
  INSERT INTO public.audit_log (user_id, role, tool, decision, reason, arguments, row_count)
  VALUES (p_user, user_role, p_tool, p_decision, p_reason, p_arguments, p_rows);
END $$;
REVOKE EXECUTE ON FUNCTION record_audit(uuid, text, text, text, jsonb, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION record_audit(uuid, text, text, text, jsonb, integer)
  TO corvane_api, corvane_mcp;

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;
-- substr(current_user, 5) turns app_support into support: the role must match the account.
CREATE POLICY documents_staff ON documents FOR SELECT TO app_support
  USING (classification IN ('public', 'internal') AND acting_role() = 'support');
CREATE POLICY documents_finance ON documents FOR SELECT TO app_finance, app_admin
  USING (acting_role() = substr(current_user, 5));

ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tickets FORCE ROW LEVEL SECURITY;
CREATE POLICY tickets_own ON tickets FOR SELECT TO app_support
  USING (assignee_id = acting_user() AND acting_role() = 'support');
CREATE POLICY tickets_admin ON tickets FOR SELECT TO app_admin USING (acting_role() = 'admin');

ALTER TABLE financial_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE financial_records FORCE ROW LEVEL SECURITY;
CREATE POLICY financial_staff ON financial_records FOR SELECT TO app_finance, app_admin
  USING (acting_role() = substr(current_user, 5));

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_admin ON audit_log FOR SELECT TO app_admin USING (acting_role() = 'admin');
