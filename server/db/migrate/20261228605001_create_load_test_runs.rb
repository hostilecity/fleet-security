# Every load test (FR-S.8, ADR 0039): what was asked for, by whom, and how it ended. One unfinished at a time.
class CreateLoadTestRuns < ActiveRecord::Migration[8.1]
  def change
    create_table :load_test_runs do |t|
      t.integer :hosts, null: false
      t.string :data, null: false
      t.integer :minutes, null: false
      t.string :state, null: false, default: "requested"
      t.references :started_by, null: false, foreign_key: { to_table: :operators }
      t.references :stopped_by, foreign_key: { to_table: :operators }
      t.string :instance # the container it was given to
      t.string :boot # and the start of its supervisor, the only one that may run it
      t.jsonb :sizing, null: false, default: {} # the server it ran on
      t.integer :online_at_start, null: false, default: 0
      t.string :failing_at_start, array: true, null: false, default: []
      t.integer :hosts_done, null: false, default: 0
      t.bigint :disk_used_bytes
      t.string :end_reason
      t.bigint :end_figure
      t.datetime :running_at
      t.datetime :ended_at
      t.timestamps
      t.index "(state <> 'finished')", unique: true, where: "state <> 'finished'", name: "index_load_test_runs_one_unfinished"
      t.check_constraint "state IN ('requested', 'setting_up', 'running', 'stopping', 'finished')", name: "load_test_runs_state_valid"
      t.check_constraint "data IN ('realistic', 'light')", name: "load_test_runs_data_valid"
      t.check_constraint "state NOT IN ('stopping', 'finished') OR (end_reason IS NOT NULL AND ended_at IS NOT NULL)", name: "load_test_runs_end_has_reason"
    end
  end
end
