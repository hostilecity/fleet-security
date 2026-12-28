module Exports
  # Every open finding of the active hosts, those kept on a host that is not evaluated now included, as the Findings page counts them.
  # After them, a row without a finding for each host that is not evaluated, silent or has an old package report: what is open there now is not known.
  class Findings < Source
    STEM = "open-findings".freeze
    SIZE = 5_000
    HOSTS = 1_000
    COLUMNS = [ *%w[finding_id host_id host hostname package architecture source_package installed_version fixed_version advisory cves severity state resolution
                    bucket rule known_exploited listening needs_ubuntu_pro first_seen_at reopened_at resolved_at], *Evidence.columns, "note" ].freeze
    LISTENING = { 1 => "loopback", 2 => "network" }.freeze
    NOT_KNOWN = "not_known".freeze

    # Of a host that is not heard from, or whose packages are not known as they are now, findings can be missing.
    def self.incomplete?(gaps) = gaps.any?

    def self.report_words(host) = host.packages_reported_at ? "package report older than #{Evidence.report_max_age.in_days.round} days" : "no package report yet"

    # findings: FleetFindings::Finding of any hosts.
    def self.rows(findings, active_only: false)
      hosts = Evidence.load(findings.map(&:host_id).uniq)
      findings.filter_map do |f|
        host = hosts[f.host_id]
        next if host.nil? || (active_only && host.enrollment_state != "active")

        [ f.id, f.host_id, host.name, host.hostname, f.package, f.architecture, f.source, f.installed_version, f.fixed_version, f.advisory_id, AdvisoryCves.of(f.advisory_id, f.aliases), f.severity,
          f.state, f.resolution, VulnerabilityTriage.bucket_for(f.bucket), VulnerabilityTriage.rule_for(f.bucket_rule), f.kev, LISTENING[f.listener], f.pro_fix,
          f.first_seen_at, f.reopened_at, f.resolved_at, *host.to_a, nil ]
      end
    end

    # The row of a host without a finding, or nil when all that can be known of it is. undecided: its findings that a filter
    # cannot tell.
    def self.host_row(id, host, undecided: 0)
      active = host.enrollment_state == "active"
      why = [ ("not evaluated" if active && !host.evaluated), ("silent for over a day" if active && host.silent), (report_words(host) if active && host.report_old), ("findings left out, not known whether they match the filters: #{undecided}" if undecided.positive?) ].compact
      return if why.empty?

      { "host_id" => id, "host" => host.name, "hostname" => host.hostname, "state" => NOT_KNOWN, **Evidence.columns.zip(host.to_a).to_h, "note" => why.join("; ") }.values_at(*COLUMNS)
    end

    def columns = COLUMNS
    def title = "Open findings"
    def self.subject = "finding"

    # position: the last finding's id, then { "hosts" => the last host's }.
    def batch(position)
      return hosts_batch(position["hosts"]) if position.is_a?(Hash)

      findings = FleetFindings.new(state: "active")
      page = findings.list(limit: SIZE, after: position || 0)
      Batch.new(rows: Findings.rows(findings.details(page), active_only: true), after: page.last&.last || { "hosts" => 0 })
    end

    def gaps = host_gaps(**evidence_gaps(Host.active))
    def expected_rows(_batch) = HostComplianceSummary.where(enrollment_state: "active").sum(:vuln_open)

    private

    def hosts_batch(after)
      hosts = Evidence.not_evaluated(Host.active).or(Evidence.silent(Host.active)).or(Evidence.report_old(Host.active)).or(Evidence.no_report(Host.active)).where(Host.arel_table[:id].gt(after))
      ids = hosts.order(:id).limit(HOSTS + 1).pluck(:id)
      page = ids.first(HOSTS)
      evidence = Evidence.load(page)
      rows = page.filter_map { |id| Findings.host_row(id, evidence.fetch(id)) }
      Batch.new(rows:, host_rows: rows.size, after: ({ "hosts" => page.last } if ids.size > HOSTS))
    end
  end
end
