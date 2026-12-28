module Exports
  # The result of every CIS-aligned check on the hosts in the Compliance pages' filters, as each host's Configuration tab has them: a
  # check with no result yet is not evaluated. A check that cannot apply to a host's distribution has no row. By host, then
  # check.
  class CisResults < Source
    STEM = "cis-results".freeze
    SIZE = 50 # hosts, each with a row for each check
    COLUMNS = %w[host_id host hostname distribution check title reference severity result excepted because evaluated_at changed_at newer_report_waiting config_reported_at last_seen_at packages_reported_at silent].freeze

    def self.filters = %i[q tag distribution status cis]

    def initialize(filters = {})
      super
      @filters = FleetCompliance.new(params).params_with(sort: nil).stringify_keys
    end

    def columns = COLUMNS
    def title = "CIS-aligned results"
    def self.subject = "result"

    # The filters choose hosts, never checks: every check of a chosen host is in the file.
    def conditions
      [ ("Search: #{params[:q]}" if params[:q]), ("Tag: #{params[:tag]}" if params[:tag]), ("Distribution: #{FleetDistributions.name(params[:distribution])}" if params[:distribution]),
        ("Hosts: #{FleetCompliance::STATUSES.fetch(params[:status]).downcase_first}" if params[:status]), ("Hosts with #{params[:cis]} failures, all their checks" if params[:cis]) ].compact
    end

    # Hosts with no result: those that a filter of results leaves out, and those whose every check is in the file as not evaluated, unless
    # they are what was asked for.
    def gaps
      hosts = ids_of(FleetCompliance.new(params).scope)
      by_result = params[:cis] || (params[:status] && params[:status] != "not_evaluated")
      asked_for = params[:status] == "not_evaluated"
      host_gaps(silent: Evidence.silent(hosts), left_out: by_result ? without_result(ids_of(FleetCompliance.new(params.except(:cis, :status)).scope)).where.not(id: hosts) : Host.none,
                no_result: asked_for ? Host.none : without_result(hosts))
    end

    def expected_rows(batch) = batch.rows.size.fdiv([ batch.rows.map(&:first).uniq.size, 1 ].max).*(FleetCompliance.new(params).total).ceil

    def batch(position)
      by_id(FleetCompliance.new(params).scope, position, SIZE) do |hosts|
        ids = hosts.map(&:id)
        results = CisResult.where(host_id: ids).select(:host_id, :cis_rule_id, :cis_rule_version_id, :result, :reason, :evaluated_at, :changed_at).group_by(&:host_id)
        platforms = CisCompliance.platforms(ids)
        excepted = CisResult.connection.select_rows(CisResult.sanitize_sql_array([ "SELECT host_id, cis_rule_id FROM cis_excepted_failures(ARRAY[?]::bigint[])", ids ])).to_set
        evidence = Evidence.load(ids)
        received = HostConfig.where(host_id: ids).pluck(:host_id, :received_at).to_h
        hosts.flat_map { |host| rows(host, results.fetch(host.id, []).index_by(&:cis_rule_id), platforms.fetch(host.id, [ nil, false, false ]), excepted, received[host.id], evidence.fetch(host.id)) }
      end
    end

    private

    def without_result(hosts) = Evidence.active(hosts).where("COALESCE(s.cis_counted, 0) = 0")

    def rows(host, results, platform, excepted, received_at, evidence)
      os, reported, superseded = platform
      rules.filter_map do |rule|
        stored = results[rule.id]
        derived = CisCompliance.derived(rule, os, reported, superseded:) unless stored
        next if derived&.result == "not_applicable"

        version = stored&.cis_rule_version_id ? versions[stored.cis_rule_version_id] : rule.current_version
        result = stored&.result || "not_evaluated"
        [ host.id, host.name, host.hostname, host.distribution_name, rule.key, version.title, version.reference, version.severity, result, (excepted.include?([ host.id, rule.id ]) if result == "fail"),
          (stored || derived)&.reason, stored&.evaluated_at, stored&.changed_at, !host.pending_config_snapshot_id.nil?, received_at, evidence.last_seen_at, evidence.packages_reported_at, evidence.silent ]
      end
    end

    def rules = @rules ||= CisRule.includes(:current_version).order(:key).select(&:current_version)
    def versions = @versions ||= Hash.new { |all, id| all[id] = CisRuleVersion.find(id) }
  end
end
