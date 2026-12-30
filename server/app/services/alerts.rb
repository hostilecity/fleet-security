# Alert events (FR-6.5, ADR 0042): what is worth telling operators about, raised once. Rules (AlertRule) say which go
# where, Alerts::Dispatch (at once) and Alerts::Digests (once a day) turn them into messages, and Alerts::Deliver sends those.
#
# - record! runs in the transaction of the change it describes, so neither can be committed without the other.
# - Nothing is written unless a rule that sends now takes the kind at that severity. With no rule, a change that would
#   raise an event costs one read of an empty table, and one that can end an event an index probe.
# - Once: a condition (kind, host, subject) has one event until clear! ends it. A unique index keeps that, so a job run
#   again, or one that runs twice, adds nothing. Losing sight of a condition is not its end: a check that could not be
#   read, or a host that is not evaluated, clears nothing.
# - An event says what changed after a rule was made. What is already so when it is made is not raised, except for what
#   Alerts::Watch looks at (stale data, failing jobs), which it sees at its next look.
module Alerts
  SEVERITIES = { "low" => 1, "medium" => 2, "high" => 3, "critical" => 4 }.freeze

  KNOWN_EXPLOITED = "vulnerability.known_exploited".freeze
  HOST_OFFLINE = "host.offline".freeze
  CIS_FAILED = "cis.failed".freeze
  DATA_STALE = "advisory_data.stale".freeze
  ROLLOUT_HALTED = "rollout.halted".freeze
  JOB_FAILED = "job.failed".freeze
  TEST = "test".freeze # a delivery's kind only: never an event
  DIGEST = "digest".freeze # likewise: one message about the events of a day, of every kind its rule takes (Digests)

  # severity: every event's of the kind, or nil when each has its own (a CIS rule's). host: whether it is about a host, so
  # a rule can pick hosts by tag.
  Kind = Data.define(:severity, :host)
  KINDS = {
    KNOWN_EXPLOITED => Kind.new(severity: "critical", host: true),
    HOST_OFFLINE => Kind.new(severity: "high", host: true),
    CIS_FAILED => Kind.new(severity: nil, host: true),
    DATA_STALE => Kind.new(severity: "high", host: false),
    ROLLOUT_HALTED => Kind.new(severity: "high", host: false),
    JOB_FAILED => Kind.new(severity: "high", host: false)
  }.freeze

  WRITE_BATCH = 1_000
  # What happened later than this from now happened before the clock was set back. Nothing waits for such a time to come again.
  # More than servers' clocks differ by.
  AHEAD = 1.minute

  module_function

  def config = Rails.configuration.x.alerts

  # The dashboard's address, for the links in messages, as url_for options.
  def dashboard
    uri = URI.parse(Rails.configuration.x.onboarding.dashboard_url || "https://#{Rails.configuration.x.fleet_hosts.dashboard}")
    { protocol: uri.scheme, host: uri.host, port: uri.port }
  end

  # Raises an event for each condition that has none uncleared. conditions: [{ host_id:, subject:, severity:, details: }],
  # each key optional; severity (a name) only for a kind with none of its own. details never hold a secret or text an
  # agent wrote. Call it inside the change's transaction, in host order as the caller's locks are.
  def record!(kind, conditions, now: Time.current)
    return if conditions.empty?
    raise ArgumentError, "Alerts.record! must run inside the transaction that makes the change" unless AlertEvent.connection.transaction_open?

    own = KINDS.fetch(kind).severity
    threshold = threshold(kind) or return
    rows = conditions.filter_map do |condition|
      severity = SEVERITIES.fetch(own || condition.fetch(:severity))
      [ condition[:host_id], condition[:subject].to_s, severity, (condition[:details] || {}).to_json ] if severity >= threshold
    end
    rows.each_slice(WRITE_BATCH) do |slice|
      hosts, subjects, severities, details = slice.transpose.map { |values| array(values) }
      AlertEvent.connection.exec_update(AlertEvent.sanitize_sql_array([ RECORD_SQL, { kind:, now:, hosts:, subjects:, severities:, details: } ]), "Alerts record")
    end
  end

  # One statement of arrays: 100 events take about 2 ms inside the matcher's transaction, where insert_all took 20.
  RECORD_SQL = <<~SQL.squish.freeze
    INSERT INTO alert_events (kind, host_id, subject, severity, details, occurred_at)
    SELECT :kind, host_id, subject, severity, details::jsonb, :now
    FROM unnest(:hosts::bigint[], :subjects::varchar[], :severities::smallint[], :details::text[]) AS e(host_id, subject, severity, details)
    ON CONFLICT DO NOTHING
  SQL

  # Ends the conditions, so each is raised again the next time it comes. conditions: [[host id, subject]] for a kind about
  # hosts (a subject "" for none), or subjects for the others. One probe of the unique index each.
  def clear!(kind, conditions, now: Time.current)
    about_hosts = KINDS.fetch(kind).host
    conditions.uniq.each_slice(WRITE_BATCH) do |slice|
      values = about_hosts ? { hosts: array(slice.map(&:first)), subjects: array(slice.map(&:last)) } : { subjects: array(slice) }
      sql = AlertEvent.sanitize_sql_array([ about_hosts ? CLEAR_HOSTS_SQL : CLEAR_SQL, { kind:, now:, **values } ])
      AlertEvent.connection.exec_update(sql, "Alerts clear")
    end
  end

  # Rows are locked in id order, as Alerts::Dispatch locks them.
  CLEAR_HOSTS_SQL = <<~SQL.squish.freeze
    UPDATE alert_events SET cleared_at = :now WHERE id IN (
      SELECT e.id FROM unnest(:hosts::bigint[], :subjects::varchar[]) AS c(host_id, subject)
      JOIN alert_events e ON e.host_id = c.host_id AND e.kind = :kind AND e.subject = c.subject AND e.cleared_at IS NULL
      ORDER BY e.id FOR UPDATE OF e)
  SQL
  CLEAR_SQL = <<~SQL.squish.freeze
    UPDATE alert_events SET cleared_at = :now WHERE id IN (
      SELECT id FROM alert_events WHERE host_id IS NULL AND kind = :kind AND subject = ANY(:subjects::varchar[]) AND cleared_at IS NULL
      ORDER BY id FOR UPDATE)
  SQL

  # For a kind that is looked at rather than changed (Alerts::Watch): raises what is so now and was not, and clears what
  # was so and is not. current: { subject => details }, or nil when it could not be read, which changes nothing.
  def sync!(kind, current, now: Time.current)
    return if current.nil?

    AlertEvent.transaction do
      known = AlertEvent.uncleared.where(kind:, host_id: nil).pluck(:subject)
      clear!(kind, known - current.keys, now:)
      record!(kind, current.except(*known).map { |subject, details| { subject:, details: } }, now:)
    end
  end

  # The lowest severity (as stored) any rule that sends now takes for the kind, or nil when none does.
  def threshold(kind) = AlertRule.sending.of_kind(kind).minimum(:min_severity)

  def array(values) = PG::TextEncoder::Array.new.encode(values.map { |value| value&.to_s })
  private_class_method :array
end
