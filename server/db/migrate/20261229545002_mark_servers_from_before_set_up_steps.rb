# Which servers were there before the set-up steps (UX-FIRSTRUN #545; owner decision 2026-12-29): those never show them, whatever they lack
# and whoever joins. This is written once, here: a server that is new after this creates its database empty, from the schema or by every
# migration, and has no operator, no host and no audit entry when this runs.
class MarkServersFromBeforeSetUpSteps < ActiveRecord::Migration[8.1]
  def up
    execute <<~SQL.squish
      INSERT INTO settings (key, value, created_at, updated_at)
      SELECT 'set_up.existing_server', 'true'::jsonb, now(), now()
       WHERE EXISTS (SELECT 1 FROM operators) OR EXISTS (SELECT 1 FROM hosts) OR EXISTS (SELECT 1 FROM audit_entries)
      ON CONFLICT (key) DO NOTHING
    SQL
  end

  def down = execute("DELETE FROM settings WHERE key = 'set_up.existing_server'")
end
