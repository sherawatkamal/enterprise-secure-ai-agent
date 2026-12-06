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
GRANT INSERT ON audit_log TO corvane_mcp;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO corvane_mcp;
GRANT SELECT ON employee_directory TO app_support, app_finance, app_admin;
GRANT SELECT ON documents TO app_support, app_finance, app_admin;
GRANT SELECT ON tickets TO app_support, app_admin;
GRANT SELECT ON financial_records TO app_finance, app_admin;
GRANT SELECT ON audit_log TO app_admin;

-- The acting user, set by the gateway for one transaction. Empty means nobody.
CREATE FUNCTION acting_user() RETURNS uuid LANGUAGE sql STABLE AS
  $$ SELECT nullif(current_setting('corvane.user_id', true), '')::uuid $$;

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;
CREATE POLICY documents_staff ON documents FOR SELECT TO app_support
  USING (classification IN ('public', 'internal'));
CREATE POLICY documents_finance ON documents FOR SELECT TO app_finance, app_admin USING (true);

ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tickets FORCE ROW LEVEL SECURITY;
CREATE POLICY tickets_own ON tickets FOR SELECT TO app_support
  USING (assignee_id = acting_user());
CREATE POLICY tickets_admin ON tickets FOR SELECT TO app_admin USING (true);

ALTER TABLE financial_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE financial_records FORCE ROW LEVEL SECURITY;
CREATE POLICY financial_staff ON financial_records FOR SELECT TO app_finance, app_admin
  USING (acting_user() IS NOT NULL);

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_append ON audit_log FOR INSERT TO corvane_mcp WITH CHECK (true);
CREATE POLICY audit_admin ON audit_log FOR SELECT TO app_admin USING (true);
