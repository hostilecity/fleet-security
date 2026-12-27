# Alert events, rules, and signed webhook deliveries (FR-6.5, ADR 0042).
#
# No foreign keys from alert_events, as on the history tables (ADR 0027): its rows are written in the matcher's, the CIS
# evaluation's, and liveness's transactions, up to 1,000 at a time, and the check would cost a lookup and a row lock each.
class CreateAlerts < ActiveRecord::Migration[8.1]
  KINDS = %w[vulnerability.known_exploited host.offline cis.failed advisory_data.stale rollout.halted job.failed].freeze

  def change
    create_table :alert_destinations do |t|
      t.string :name, limit: 100, null: false
      t.text :url, null: false     # encrypted: a webhook's address often holds a token
      t.text :secret, null: false  # encrypted: the key the deliveries are signed with
      t.string :address, limit: 300, null: false # the address's host and port, all that is ever shown of it
      t.datetime :paused_at
      t.datetime :last_attempt_at
      t.timestamps
    end

    create_table :alert_rules do |t|
      t.string :name, limit: 100, null: false
      t.string :kinds, array: true, null: false
      t.string :tags, array: true, null: false, default: []
      t.integer :min_severity, limit: 2, null: false, default: 1
      t.datetime :paused_at
      t.references :alert_destination, null: false, foreign_key: true
      t.timestamps
      t.check_constraint "cardinality(kinds) > 0 AND kinds <@ ARRAY[#{KINDS.map { |kind| "'#{kind}'" }.join(', ')}]::varchar[]", name: "alert_rules_kinds_valid"
      t.check_constraint "min_severity BETWEEN 1 AND 4", name: "alert_rules_min_severity_valid"
    end

    # When liveness was last evaluated, and until when hosts that turn Offline are not told (LivenessClock): one row.
    create_table :liveness_clock, id: false do |t|
      t.integer :id, limit: 2, primary_key: true, default: 1
      t.datetime :last_run_at, null: false
      t.datetime :held_since
      t.datetime :held_until
      t.check_constraint "id = 1", name: "liveness_clock_one_row"
      t.check_constraint "(held_since IS NULL) = (held_until IS NULL)", name: "liveness_clock_held_whole"
    end

    create_table :alert_batches do |t|
      t.string :kind, limit: 40, null: false
      t.datetime :closed_at, null: false
      t.datetime :dispatched_at
      t.index :id, name: "index_alert_batches_not_dispatched", where: "dispatched_at IS NULL"
    end

    create_table :alert_events do |t|
      t.string :kind, limit: 40, null: false
      t.bigint :host_id
      t.string :subject, limit: 200, null: false, default: ""
      t.integer :severity, limit: 2, null: false
      t.jsonb :details, null: false, default: {}
      t.datetime :occurred_at, null: false
      t.datetime :cleared_at
      t.bigint :alert_batch_id
      # One uncleared event for each condition: what makes a repeated job raise nothing twice.
      t.index %i[host_id kind subject], unique: true, nulls_not_distinct: true, where: "cleared_at IS NULL", name: "index_alert_events_uncleared"
      t.index %i[kind occurred_at], where: "alert_batch_id IS NULL", name: "index_alert_events_waiting"
      t.index :alert_batch_id, where: "alert_batch_id IS NOT NULL"
      t.index :cleared_at, where: "cleared_at IS NOT NULL"
      t.check_constraint "severity BETWEEN 1 AND 4", name: "alert_events_severity_valid"
    end

    create_table :alert_deliveries do |t|
      t.uuid :uid, null: false
      t.string :kind, limit: 40, null: false
      t.references :alert_destination, null: false, foreign_key: true
      t.references :alert_rule, foreign_key: { on_delete: :nullify }
      t.references :alert_batch, foreign_key: true, index: false
      t.text :body, null: false # the exact bytes that are signed and sent
      t.string :state, limit: 16, null: false
      t.integer :attempts, limit: 2, null: false, default: 0
      t.datetime :next_attempt_at
      t.datetime :last_attempt_at
      t.datetime :delivered_at
      t.integer :response_code, limit: 2
      t.string :error, limit: 300
      t.datetime :created_at, null: false
      t.index :uid, unique: true
      t.index %i[alert_batch_id alert_rule_id], unique: true
      t.index :next_attempt_at, where: "next_attempt_at IS NOT NULL"
      t.index :created_at
      t.check_constraint "state IN ('pending', 'sending', 'delivered', 'failed')", name: "alert_deliveries_state_valid"
      t.check_constraint "(state IN ('pending', 'sending')) = (next_attempt_at IS NOT NULL)", name: "alert_deliveries_next_attempt_when_unfinished"
    end
  end
end
