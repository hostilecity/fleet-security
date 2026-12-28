module Exports
  # The result of every CIS-aligned check on the hosts in the Compliance pages' filters, as each host's Configuration tab has them: a
  # check with no result yet is not evaluated. A check that cannot apply to a host's distribution has no row. By host, then
  # check.
  class CisResults < Source
    STEM = "cis-results".freeze
    SIZE = 50 # hosts, each with a row for each check
    COLUMNS = %w[host_id host hostname distribution check title reference severity result excepted because evaluated_at changed_at newer_report_waiting config_reported_at].freeze

    def self.filters = %i[q tag distribution status cis]

    def initialize(filters = {})
      super
      @filters = FleetCompliance.new(params).params_with(sort: nil).stringify_keys
    end

    def columns = COLUMNS
    def title = "CIS-aligned results"

    def batch(position)
      by_id(FleetCompliance.new(params).scope, position, SIZE) do |hosts|
        ids = hosts.map(&:id)
        results = CisResult.where(host_id: ids).select(:host_id, :cis_rule_id, :cis_rule_version_id, :result, :reason, :evaluated_at, :changed_at).group_by(&:host_id)
        platforms = CisCompliance.platforms(ids)
        excepted = CisResult.connection.select_rows(CisResult.sanitize_sql_array([ "SELECT host_id, cis_rule_id FROM cis_excepted_failures(ARRAY[?]::bigint[])", ids ])).to_set
        received = HostConfig.where(host_id: ids).pluck(:host_id, :received_at).to_h
        hosts.flat_map { |host| rows(host, results.fetch(host.id, []).index_by(&:cis_rule_id), platforms.fetch(host.id, [ nil, false, false ]), excepted, received[host.id]) }
      end
    end

    private

    def rows(host, results, platform, excepted, received_at)
      os, reported, superseded = platform
      rules.filter_map do |rule|
        stored = results[rule.id]
        derived = CisCompliance.derived(rule, os, reported, superseded:) unless stored
        next if derived&.result == "not_applicable"

        version = stored&.cis_rule_version_id ? versions[stored.cis_rule_version_id] : rule.current_version
        result = stored&.result || "not_evaluated"
        [ host.id, host.name, host.hostname, host.distribution_name, rule.key, version.title, version.reference, version.severity, result, (excepted.include?([ host.id, rule.id ]) if result == "fail"),
          (stored || derived)&.reason, stored&.evaluated_at, stored&.changed_at, !host.pending_config_snapshot_id.nil?, received_at ]
      end
    end

    def rules = @rules ||= CisRule.includes(:current_version).order(:key).select(&:current_version)
    def versions = @versions ||= Hash.new { |all, id| all[id] = CisRuleVersion.find(id) }
  end
end
