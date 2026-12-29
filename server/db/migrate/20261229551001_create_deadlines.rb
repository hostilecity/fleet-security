# SLA-POLICY (#551, FR-6.8, ADR 0051): how many days a finding with a fix may stay open, as a policy the operator sets, and
# each finding's deadline. There is no policy after the migration, so nothing has a deadline until an operator sets one.
#
# - vulnerability_findings.fix_since: when the finding entered Fix available, written by a trigger from now on, with or
#   without a policy. NULL on a finding that was in it before this migration: since when is not known, and is never guessed.
#   No row is rewritten.
# - deadline_policies: one row a change, never edited (deadline_policies_guard). The newest is in force; active false turns
#   deadlines off.
# - finding_deadlines: one row for each time a finding had a deadline: from when it counts, the days, the day it is due, and
#   how it ended. One open row (ended_at NULL) a finding. No foreign keys, as the history tables: it outlives its finding.
# - host_deadlines: derived, each host's counts of its open deadlines under the policy in policy_id.
# - deadline_queue: the hosts DeadlineJob has to work out again, appended by triggers.
# - deadline_daily_totals: the fleet's counts, one row a UTC day.
#
# Each step on a busy table is a transaction of its own and waits at most 3 s for its lock; it can be run again from the
# start.
class CreateDeadlines < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  TERMS = %w[known_exploited critical high medium low].freeze
  ENDINGS = %w[fixed removed withdrawn not_affected not_due policy retired unknown].freeze

  def up
    step { create_tables }
    step do
      add_column :vulnerability_findings, :fix_since, :datetime, if_not_exists: true
      %i[finding_fix_since finding_deadlines_queue].each { |name| execute sql("functions", name) }
      triggers(:vulnerability_findings, :finding_fix_since_insert, :finding_fix_since_update, :finding_deadlines_findings_insert, :finding_deadlines_findings_update)
    end
    step { triggers(:advisories, :finding_deadlines_advisories_update) }
    step { triggers(:hosts, :finding_deadlines_hosts_update) }
  end

  def down
    step { drop_triggers(:hosts, :finding_deadlines_hosts_update) }
    step { drop_triggers(:advisories, :finding_deadlines_advisories_update) }
    step do
      drop_triggers(:vulnerability_findings, :finding_fix_since_insert, :finding_fix_since_update, :finding_deadlines_findings_insert, :finding_deadlines_findings_update)
      remove_column :vulnerability_findings, :fix_since, if_exists: true
    end
    step do
      %i[deadline_daily_totals deadline_queue host_deadlines finding_deadlines deadline_policies].each { |table| drop_table table, if_exists: true }
      execute "DROP FUNCTION IF EXISTS finding_deadlines_queue(), finding_fix_since(), deadline_policies_guard()"
    end
  end

  private

  def create_tables
    return if table_exists?(:deadline_policies)

    create_table :deadline_policies do |t|
      t.boolean :active, null: false
      t.jsonb :days, null: false, default: {}     # { "critical" => 15 }: the terms that have a deadline
      t.jsonb :tag_days, null: false, default: {} # { "prod" => { "critical" => 7 } }: shorter ones for a tag
      t.references :created_by, index: false, foreign_key: { to_table: :operators } # NULL: from the command line
      t.datetime :created_at, null: false
      t.check_constraint "jsonb_typeof(days) = 'object' AND jsonb_typeof(tag_days) = 'object' AND octet_length(tag_days::text) <= 8192", name: "deadline_policies_days_objects"
      t.check_constraint "active = (days <> '{}'::jsonb OR tag_days <> '{}'::jsonb)", name: "deadline_policies_active_with_days"
    end
    execute sql("functions", :deadline_policies_guard)
    triggers(:deadline_policies, :deadline_policies_guard, :deadline_policies_no_truncate)

    create_table :finding_deadlines do |t|
      t.bigint :finding_id, null: false
      t.bigint :host_id, null: false
      t.bigint :advisory_id, null: false
      t.datetime :started_at, null: false
      t.boolean :start_exact, null: false # false: the fix was there before its time was recorded, at started_at at the latest
      t.boolean :known_exploited, null: false
      t.string :term, limit: 16, null: false # which of the policy's terms gave the days
      t.string :tag, limit: 32               # and the tag they are for, NULL for every host's
      t.integer :days, null: false
      t.datetime :due_at, null: false
      t.bigint :policy_id, null: false
      # The first time it was overdue, and under which policy: kept whatever policy, severity or tag comes after.
      t.datetime :overdue_since
      t.bigint :overdue_policy_id
      t.datetime :ended_at
      t.string :ended_why, limit: 16
      t.string :outcome, limit: 8
      t.index :finding_id, unique: true, where: "ended_at IS NULL", name: "index_finding_deadlines_open"
      t.index %i[finding_id id], where: "ended_at IS NOT NULL", name: "index_finding_deadlines_ended"
      t.index :host_id, where: "ended_at IS NULL", name: "index_finding_deadlines_open_host"
      t.index :ended_at, where: "ended_at IS NOT NULL", name: "index_finding_deadlines_on_ended_at"
      t.check_constraint "term IN (#{quoted(TERMS)})", name: "finding_deadlines_term_valid"
      t.check_constraint "(overdue_since IS NULL) = (overdue_policy_id IS NULL)", name: "finding_deadlines_overdue_policy"
      t.check_constraint "(ended_at IS NULL) = (ended_why IS NULL) AND (ended_at IS NULL) = (outcome IS NULL)", name: "finding_deadlines_ended"
      t.check_constraint "ended_why IS NULL OR ended_why IN (#{quoted(ENDINGS)})", name: "finding_deadlines_ended_why_valid"
      # Met only on known facts: since when it counts, that it was fixed or removed, and by the day it was due.
      t.check_constraint "outcome IS NULL OR outcome IN ('missed', 'unknown', 'none') OR (outcome = 'met' AND start_exact AND ended_why IN ('fixed', 'removed') AND ended_at <= due_at)",
                         name: "finding_deadlines_outcome_valid"
    end

    create_table :host_deadlines, id: false do |t|
      t.bigint :host_id, null: false, primary_key: true, default: nil
      t.bigint :policy_id, null: false
      t.integer :overdue, null: false
      t.integer :overdue_known_exploited, null: false
      t.integer :due, null: false
      t.integer :due_unless_listed, null: false # of those, the ones that would be due sooner if they were known to be exploited
      t.integer :none_unless_listed, null: false # findings with a fix and no days, that would have some if they were
      t.integer :exploited_days # the host's days for a known exploited one
      t.integer :start_unknown, null: false # not due yet, counted from a time that is only the latest possible
      t.datetime :next_due_at
      t.datetime :counted_at, null: false
      t.index :next_due_at, where: "next_due_at IS NOT NULL"
    end

    create_table :deadline_queue do |t|
      t.bigint :host_id, null: false
      t.integer :kind, limit: 2, null: false, default: 0 # finding_deadlines_queue; 0: a routine look, no change is waiting
      t.datetime :queued_at, null: false, default: -> { "timezone('UTC', now())" }
      t.index :host_id
    end

    create_table :deadline_daily_totals, id: false do |t|
      t.date :day, null: false, primary_key: true
      t.datetime :taken_at, null: false
      t.bigint :policy_id, null: false
      t.integer :hosts, null: false
      t.integer :hosts_unknown, null: false # their deadlines still to come are in unknown, not in due
      t.boolean :data_stale, null: false    # a source the deadlines depend on was old or missing
      %i[overdue overdue_known_exploited due unknown start_unknown met missed ended_unknown].each { |count| t.bigint count, null: false }
      t.integer :hosts_overdue, null: false
    end
  end

  def step(&)
    transaction do
      execute "SET LOCAL lock_timeout = '3s'"
      yield
    end
  end

  def triggers(table, *names)
    drop_triggers(table, *names)
    names.each { |name| execute sql("triggers", name) }
  end

  def drop_triggers(table, *names) = names.each { |name| execute "DROP TRIGGER IF EXISTS #{name} ON #{table}" }

  def sql(kind, name) = Rails.root.join("db/#{kind}/#{name}_v01.sql").read
  def quoted(values) = values.map { |value| connection.quote(value) }.join(", ")
end
