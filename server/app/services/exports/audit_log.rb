module Exports
  # The audit log in its page's filters (::AuditLog), newest first. What is recorded after the first batch is newer than it, so it is not
  # in the file. changes is as recorded.
  class AuditLog < Source
    STEM = "audit-log".freeze
    SIZE = 1_000
    COLUMNS = %w[occurred_at actor_type actor actor_id action action_name target_type target target_id changes request_id entry_id].freeze

    def self.filters = ::AuditLog::PARAMS - %i[before after]

    def initialize(filters = {})
      super
      raise ActiveRecord::RecordNotFound, "no such dates" unless log.valid?

      @filters = log.filter_params.stringify_keys.transform_values(&:to_s)
    end

    def columns = COLUMNS
    def title = "Audit log"
    def self.subject = "entry"

    def conditions
      helpers = ApplicationController.helpers
      kind = ::AuditLog::ACTOR_TYPES[log.actor_type]
      [ ("Action: #{helpers.audit_label(log.action)}" if log.action), ("Actor: #{[ log.actor, kind&.downcase ].compact.join(', ').upcase_first}" if log.actor || kind), ("Target: #{log.target}" if log.target),
        ("Host: #{log.host&.name || "no such host (#{log.host_id})"}" if log.host_id), (helpers.audit_date_range(log.from, log.to).upcase_first if log.from || log.to), ("Sign-ins hidden" if log.hide_sign_ins?) ].compact
    end

    def batch(position)
      rows = log.scope
      rows = rows.where("#{::AuditLog::KEY} < (?, ?)", *position) if position
      rows = rows.order(*::AuditLog::NEWEST_FIRST).limit(SIZE + 1).to_a
      page = rows.first(SIZE)
      records = ::AuditLog::Records.for(page)
      Batch.new(rows: page.map { |entry| row(entry, records) }, after: ([ page.last.occurred_at.utc.iso8601(6), page.last.id ] if rows.size > SIZE))
    end

    private

    def log = @log ||= ::AuditLog.new(params)

    def row(entry, records)
      [ entry.occurred_at, entry.actor_type, actor(entry, records), entry.actor_id, entry.action, ApplicationController.helpers.audit_entry_label(entry),
        entry.target_type, target(entry, records), entry.target_id, entry.changeset, entry.request_id, entry.id ]
    end

    # The names now, nil for a record that is gone; what the entry recorded is in its changes.
    def actor(entry, records)
      case entry.actor_type
      when "operator" then records.operators[entry.actor_id]&.email
      when "host" then records.hosts[entry.actor_id]&.name
      when "service_credential" then records.service_credentials[entry.actor_id]&.name
      end
    end

    def target(entry, records)
      id = entry.target_id
      case entry.target_type
      when "Host" then records.hosts[id]&.name
      when "Operator" then records.operators[id]&.email
      when "OnboardingRequest" then records.requests[id]&.hostname
      when "CisRule" then records.rules[id]
      when "ServiceCredential" then records.service_credentials[id]&.name
      when "Setting" then records.settings[id]
      when "OperatorAllowlistEntry" then records.allowlist[id]
      end
    end
  end
end
