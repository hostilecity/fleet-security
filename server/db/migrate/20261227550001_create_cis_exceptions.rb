# CIS-EXCEPTIONS (#550, FR-6.6, ADR 0044): a CIS-aligned rule excepted on one host or on every host with a tag, with a
# reason and a last day. An exception changes no result: a failure it covers is still a failure, counted as excepted beside.
#
# - cis_exceptions: one row per exception, kept for ever (cis_exceptions_guard), as finding_decisions are. One current
#   (ended_at NULL) per rule and host, and per rule and tag.
# - cis_exception_hosts: derived, one row per host and exception that covers a failure on it, for the number of hosts of an
#   exception or a rule. No foreign keys: host_compliance_summaries_exceptions alone writes it, and neither hosts nor
#   exceptions are ever deleted, so a key would only add locks on busy rows.
# - cis_exception_recounts: the exceptions whose hosts CisExceptionRecountJob has yet to recount.
# - host_compliance_summaries.cis_excepted_*: each host's excepted failures by severity, a part of cis_critical to cis_low.
#
# There is no exception yet, so 0 is right for every host and nothing is backfilled. PostgreSQL stores the default once
# rather than in each row. Each step on a busy table is a transaction of its own and waits at most 3 s for its lock; the
# migration can be run again from the start.
class CreateCisExceptions < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  SEVERITIES = %w[critical high medium low].freeze
  ENDINGS = %w[operator replaced expired retired].freeze
  # The most days one may last (owner decision 2026-12-27); a setting can only lower it.
  LIMIT = 365

  def up
    create_exceptions
    create_derived
    step { SEVERITIES.each { |severity| add_column :host_compliance_summaries, :"cis_excepted_#{severity}", :integer, null: false, default: 0, if_not_exists: true } }
    step do
      execute function_sql(:cis_excepted_failures, 1)
      execute function_sql(:host_compliance_summaries_exceptions, 1)
      execute function_sql(:host_compliance_summaries_flush, 6)
    end
  end

  def down
    step { execute function_sql(:host_compliance_summaries_flush, 5) }
    execute "DROP FUNCTION IF EXISTS host_compliance_summaries_exceptions(bigint[]), cis_excepted_failures(bigint[])"
    step { SEVERITIES.each { |severity| remove_column :host_compliance_summaries, :"cis_excepted_#{severity}", if_exists: true } }
    # Dropping cis_exceptions locks hosts, which every heartbeat reads and writes, so this waits no longer than the rest.
    %i[cis_exception_recounts cis_exception_hosts cis_exceptions].each { |table| step { drop_table table, if_exists: true } }
    execute "DROP FUNCTION IF EXISTS cis_exceptions_guard(), cis_exceptions_changed()"
  end

  private

  def create_exceptions
    step do
      next if table_exists?(:cis_exceptions)

      create_table :cis_exceptions do |t|
        t.references :cis_rule, null: false, index: false, foreign_key: true
        # Where: one host, or every host with the tag.
        t.references :host, index: false, foreign_key: true
        t.string :tag, limit: 32
        t.text :reason, null: false
        # The rule's severity when it was made. A rule edited to a higher one suspends it.
        t.string :severity, limit: 16, null: false
        t.date :expires_on, null: false
        # NULL: recorded from the command line on the server.
        t.references :created_by, index: false, foreign_key: { to_table: :operators }
        t.string :request_id, limit: 128
        t.datetime :suspended_at
        t.string :suspended_severity, limit: 16
        t.datetime :ended_at
        t.string :ended_why, limit: 16
        t.references :ended_by, index: false, foreign_key: { to_table: :operators }
        t.timestamps

        # The first two also find a host's exceptions, by its id and by its tags (cis_excepted_failures).
        t.index %i[host_id cis_rule_id], unique: true, where: "ended_at IS NULL AND host_id IS NOT NULL", name: "index_cis_exceptions_current_host"
        t.index %i[tag cis_rule_id], unique: true, where: "ended_at IS NULL AND tag IS NOT NULL", name: "index_cis_exceptions_current_tag"
        t.index :cis_rule_id, where: "ended_at IS NULL", name: "index_cis_exceptions_current_rule"
        t.index :id, where: "ended_at IS NULL", name: "index_cis_exceptions_current"
        # The second factor's count: an operator's exceptions over the last 15 minutes.
        t.index %i[created_by_id created_at], name: "index_cis_exceptions_operator_window"

        t.check_constraint "(host_id IS NULL) <> (tag IS NULL)", name: "cis_exceptions_one_target"
        t.check_constraint "char_length(reason) BETWEEN 10 AND 1000", name: "cis_exceptions_reason_length"
        t.check_constraint "severity IN (#{quoted(SEVERITIES)})", name: "cis_exceptions_severity_valid"
        t.check_constraint "expires_on <= created_at::date + #{LIMIT}", name: "cis_exceptions_expires_within_limit"
        t.check_constraint "(suspended_at IS NULL) = (suspended_severity IS NULL)", name: "cis_exceptions_suspended_severity"
        t.check_constraint "suspended_severity IS NULL OR suspended_severity IN (#{quoted(SEVERITIES)})", name: "cis_exceptions_suspended_severity_valid"
        t.check_constraint "(ended_at IS NULL) = (ended_why IS NULL)", name: "cis_exceptions_ended_why"
        t.check_constraint "ended_why IS NULL OR ended_why IN (#{quoted(ENDINGS)})", name: "cis_exceptions_ended_why_valid"
        t.check_constraint "ended_by_id IS NULL OR ended_why IN ('operator', 'replaced')", name: "cis_exceptions_ended_by"
      end
      create_table(:cis_exception_recounts, id: false) do |t|
        t.bigint :cis_exception_id, null: false, primary_key: true, default: nil
        t.datetime :queued_at, null: false
      end
      create_function :cis_exceptions_guard
      create_function :cis_exceptions_changed
      create_trigger :cis_exceptions_guard, on: :cis_exceptions
      create_trigger :cis_exceptions_no_truncate, on: :cis_exceptions
      create_trigger :cis_exceptions_changed, on: :cis_exceptions
    end
  end

  def create_derived
    create_table :cis_exception_hosts, primary_key: %i[host_id cis_exception_id], if_not_exists: true do |t|
      t.bigint :host_id, null: false
      t.bigint :cis_exception_id, null: false
      t.bigint :cis_rule_id, null: false
      t.index :cis_exception_id
      t.index %i[cis_rule_id host_id]
    end
  end

  def step
    transaction do
      execute "SET LOCAL lock_timeout = '3s'"
      yield
    end
  end

  def quoted(values) = values.map { |value| "'#{value}'" }.join(", ")
  def function_sql(name, version) = Rails.root.join("db/functions/#{name}_v#{format('%02d', version)}.sql").read
end
