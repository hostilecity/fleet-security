module Exports
  # The fleet list's hosts (FleetList), with what it shows of each. Counts of a host that was never evaluated are not known, never 0;
  # one that is not evaluated now keeps what its last evaluation found, and the two evaluated columns say so.
  class Hosts < Source
    STEM = "hosts".freeze
    SIZE = 500
    SEVERITIES = FleetCompliance::VULN_SEVERITIES
    CIS_SEVERITIES = FleetCompliance::CIS_SEVERITIES
    COLUMNS = [ *%w[host_id host hostname status distribution tags agent_version first_seen_at last_seen_at
                    silent package_report_old vulnerabilities_evaluated vulnerabilities_evaluated_at not_evaluated_because exposure open_findings], *SEVERITIES.map { |s| "open_#{s}" },
                *%w[known_exploited fix_available needs_attention low_risk ignorable work_items packages_reported_at
                    cis_evaluated cis_evaluated_at cis_pass_rate cis_passed cis_failed], *CIS_SEVERITIES.map { |s| "cis_failed_#{s}" }, *%w[cis_not_readable config_reported_at] ].freeze

    def self.filters = FleetList::PARAMS - %i[sort dir after before]

    # As the list understands them: a value it does not know filters nothing.
    def initialize(filters = {})
      super
      @filters = FleetList.new(params).list_params.stringify_keys.slice(*self.class.filters.map(&:to_s))
    end

    def columns = COLUMNS
    def title = "Hosts"

    def conditions
      filters.map do |name, value|
        case name
        when "q" then "Search: #{value}"
        when "tag" then "Tag: #{value}"
        when "status" then "Agent: #{FleetList::STATUSES.fetch(value)}"
        when "distribution" then "Distribution: #{FleetDistributions.name(value)}"
        when "baseline" then "Baseline: #{FleetList::BASELINE_FILTERS.fetch(value)}"
        when "vulns" then FleetList::VULN_FILTERS.fetch(value).first
        when "recovery" then "Recovery mode not set up"
        when "restarts" then "Agent restarted too often"
        when "terminated" then "Likely terminated"
        when "fix" then value == FleetList::EXPLOITED ? "Update for a known exploited flaw" : "Fix waiting in #{value}"
        when "silent" then "Silent for over a day"
        else "#{name.humanize}: #{value.tr('_', ' ')}"
        end
      end
    end

    # Nothing is known to be exploited while the list of what is was never imported.
    def unknown? = [ params[:vulns], params[:fix] ].include?(FleetList::EXPLOITED) && never_imported?(Signals::KEV)

    # left_out: hosts that are not evaluated, or not triaged yet, and so in none of the lists a filter of findings makes.
    def gaps
      hosts = ids_of(FleetList.new(params).scope)
      host_gaps(**last_known_gaps(hosts), left_out: findings_filter? ? unscored.where.not(id: hosts) : Host.none)
    end

    def expected_rows(_batch) = FleetList.new(params).total

    def batch(position)
      by_id(FleetList.new(params).scope, position, SIZE) do |hosts|
        compliance = FleetCompliance.rows_for(hosts)
        ids = hosts.map(&:id)
        evidence = Evidence.load(ids)
        checked = CisResult.where(host_id: ids).group(:host_id).maximum(:evaluated_at)
        hosts.map { |host| row(host, compliance.fetch(host.id), evidence.fetch(host.id), checked[host.id]) }
      end
    end

    private

    ABOUT_THE_UNKNOWN = %w[no_exposure not_evaluated].freeze

    def findings_filter? = params[:fix].present? || (params[:vulns].present? && ABOUT_THE_UNKNOWN.exclude?(params[:vulns]))
    def unscored = Evidence.active(ids_of(FleetList.new(params.except(:vulns, :fix)).scope)).where("s.exposure_tier IS NULL")

    def row(host, facts, evidence, checked_at)
      known = facts.vulns_evaluated? || facts.vulns_open.positive?
      count = ->(value) { value if known }
      status = FleetList.status_of(host)
      [
        host.id, host.name, host.hostname, FleetList::STATUSES.fetch(status, status.humanize), host.distribution_name, host.tags, host.agent_version, host.first_seen_at, evidence.last_seen_at,
        evidence.silent, evidence.package_report_old, facts.vulns_evaluated?, evidence.evaluated_at, (facts.vuln_reason unless facts.vulns_evaluated?), (VulnerabilityExposure.tier_name(facts.scores.exposure_tier) if facts.scores.scored?),
        count.(facts.vulns_open), *SEVERITIES.map { |s| count.(facts.vulns.fetch(s)) }, count.(host.vuln_kev_advisories),
        *%w[fix attention low_risk ignorable].map { |bucket| count.(facts.buckets.fetch(bucket)) }, (facts.scores.work_items if facts.scores.scored?), evidence.packages_reported_at,
        facts.cis_evaluated?, (checked_at if facts.cis_evaluated?), facts.pass_rate&.round(4), *[ facts.cis_passed, facts.cis_failed, *CIS_SEVERITIES.map { |s| facts.cis.fetch(s) }, facts.host.cis_not_readable ]
          .map { |value| value if facts.cis_evaluated? }, facts.config_received_at
      ]
    end
  end
end
