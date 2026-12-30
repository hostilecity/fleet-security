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

    # As the list understands and names them (#542): a value it does not know filters nothing, and an old link's vulns= is one of
    # exposure, findings and work.
    def initialize(filters = {})
      super
      @filters = FleetList.new(params).list_params.stringify_keys.slice(*self.class.filters.map(&:to_s))
    end

    def columns = COLUMNS
    def title = "Hosts"

    # In the words of the list's own chips.
    def conditions
      list = FleetList.new(params)
      filters.map { |name, value| ApplicationController.helpers.fleet_chip_words(list, name.to_sym, value) || "#{name.humanize}: #{value.tr('_', ' ')}" }
    end

    # Nothing is known to be exploited while the list of what is was never imported. "Act first" is what is known exploited too.
    EXPLOITED = [ FleetList::EXPLOITED, "act_first" ].freeze
    def unknown? = (EXPLOITED.include?(params[:exposure]) || params[:fix] == FleetList::EXPLOITED) && never_imported?(Signals::KEV) || FleetList.new(params).deadlines_off?

    # What a filter of findings leaves out and cannot tell (reviews of #639, R7 and R8, and #671, S2 and S3): hosts that are not evaluated,
    # those not triaged yet, those it judged by what was last known of them, silent or with an old package report, and those whose agent
    # could not tell whether a reboot is required; and, of overdue findings, those whose deadlines are not known (#551).
    def gaps
      hosts = ids_of(FleetList.new(params).scope)
      gaps = last_known_gaps(hosts)
      return host_gaps(**gaps) unless findings_filter?

      others = Evidence.active(ids_of(FleetList.new(params.except(*ABOUT_FINDINGS)).scope)).where.not(id: hosts)
      scored = others.where("s.exposure_tier IS NOT NULL")
      host_gaps(**gaps, left_out: others.where("s.exposure_tier IS NULL").where(Evidence::NOT_EVALUATED), left_out_old: Evidence.last_known(scored),
                not_triaged: others.where("s.exposure_tier IS NULL AND s.vuln_evaluated").where(id: matching_severity), reboot_unknown: reboot_unknown(scored),
                deadline_not_known: deadline_not_known(scored))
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

    ABOUT_THE_UNKNOWN = %w[no_exposure not_evaluated unknown no_data].freeze

    # The filters that read what an evaluation found.
    ABOUT_FINDINGS = %i[exposure findings work fix deadline].freeze

    # Hosts that may have an overdue finding and are not in the list of those that have: not worked out yet, or the days are not known for
    # another reason than those named before.
    def deadline_not_known(scored)
      return Host.none unless params[:deadline] == "overdue"

      scored.where(id: ids_of(FleetList.new(params.merge(deadline: "unknown")).scope)).where.not(id: Evidence.last_known(scored).select(:id))
    end

    def findings_filter? = params.slice(*ABOUT_FINDINGS).values.any? { |value| ABOUT_THE_UNKNOWN.exclude?(value) }

    # A finding's severity is known before it is triaged: a host without one of the severity asked for does not match, whatever else is.
    def matching_severity
      by_triage = FleetList::SEVERITY_FILTERS.key?(params[:findings]) ? ABOUT_FINDINGS - %i[findings] : ABOUT_FINDINGS
      ids_of(FleetList.new(params.except(*by_triage)).scope)
    end

    # The filters that ask whether a reboot is required, and the hosts that only the answer keeps out of them.
    REBOOT_FILTERS = { "nothing_to_install" => "s.work_items = 0", "reboot" => "NOT s.work_reboot" }.freeze
    def reboot_unknown(scored)
      return Host.none unless (undecided = REBOOT_FILTERS[params[:work]])

      scored.where(undecided).where(id: ids_of(FleetList.new(params.except(:work)).scope)).where.not(id: Evidence.last_known(scored).select(:id))
            .where("EXISTS (SELECT 1 FROM host_applicability a WHERE a.host_id = hosts.id AND a.reboot_unknown_reason IS NOT NULL)")
    end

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
