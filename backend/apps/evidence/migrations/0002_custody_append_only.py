"""Chain-of-custody records are insert-only (no UPDATE / DELETE / TRUNCATE)."""

from django.db import migrations

SQL = r"""
CREATE OR REPLACE FUNCTION dfir_custody_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'chain of custody is append-only (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$ LANGUAGE plpgsql;

CREATE TRIGGER custody_append_only BEFORE UPDATE OR DELETE ON evidence_custodyevent
  FOR EACH ROW EXECUTE FUNCTION dfir_custody_append_only();
CREATE TRIGGER custody_no_truncate BEFORE TRUNCATE ON evidence_custodyevent
  FOR EACH STATEMENT EXECUTE FUNCTION dfir_reject_truncate();
"""

REVERSE = r"""
DROP TRIGGER IF EXISTS custody_append_only ON evidence_custodyevent;
DROP TRIGGER IF EXISTS custody_no_truncate ON evidence_custodyevent;
DROP FUNCTION IF EXISTS dfir_custody_append_only();
"""


class Migration(migrations.Migration):
    # dfir_reject_truncate() is created by the audit migration.
    dependencies = [("evidence", "0001_initial"), ("audit", "0002_append_only")]
    operations = [migrations.RunSQL(SQL, REVERSE)]
