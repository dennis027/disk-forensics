"""Make the audit log append-only at the database level.

Even a compromised application account cannot rewrite history: UPDATE, DELETE and
TRUNCATE are rejected by triggers. The single permitted UPDATE is the one the
service performs inside the insert transaction: replacing the 'pending-' placeholder
hash with the final hash, with every other column unchanged.
Tampering by a database superuser (who can drop triggers) is still detected by
`verify_chain`, because every entry hash covers its predecessor.
"""

from django.db import migrations

SQL = r"""
CREATE OR REPLACE FUNCTION dfir_audit_append_only() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'UPDATE'
     AND OLD.entry_hash LIKE 'pending-%'
     AND NEW.entry_hash NOT LIKE 'pending-%'
     AND (to_jsonb(NEW) - 'entry_hash') = (to_jsonb(OLD) - 'entry_hash') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'audit log is append-only (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION dfir_reject_truncate() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '% is append-only (TRUNCATE rejected)', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$ LANGUAGE plpgsql;

CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_auditentry
  FOR EACH ROW EXECUTE FUNCTION dfir_audit_append_only();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_auditentry
  FOR EACH STATEMENT EXECUTE FUNCTION dfir_reject_truncate();
"""

REVERSE = r"""
DROP TRIGGER IF EXISTS audit_append_only ON audit_auditentry;
DROP TRIGGER IF EXISTS audit_no_truncate ON audit_auditentry;
DROP FUNCTION IF EXISTS dfir_audit_append_only();
"""


class Migration(migrations.Migration):
    dependencies = [("audit", "0001_initial")]
    operations = [migrations.RunSQL(SQL, REVERSE)]
