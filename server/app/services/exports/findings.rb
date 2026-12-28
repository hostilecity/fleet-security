module Exports
  # Every open finding of the active hosts, those kept on a host that is not evaluated now included, as the Findings page counts them.
  class Findings < Source
    STEM = "open-findings".freeze
    SIZE = 5_000
    COLUMNS = %w[finding_id host_id host hostname package architecture source_package installed_version fixed_version advisory cves severity state resolution
                 bucket rule known_exploited listening needs_ubuntu_pro first_seen_at reopened_at resolved_at host_evaluated host_evaluated_at].freeze
    LISTENING = { 1 => "loopback", 2 => "network" }.freeze

    # { host id => [name, hostname, enrollment state] }
    def self.hosts(ids) = Host.where(id: ids).pluck(:id, :name, :hostname, :enrollment_state).to_h { |id, *rest| [ id, rest ] }

    # { host id => [whether it is evaluated now, when its findings were last checked] }
    def self.evaluations(ids)
      at = Arel.sql(HostVulnerabilityEvaluation.kept_from_sql("host_vulnerability_evaluations").fetch(:at))
      HostVulnerabilityEvaluation.where(host_id: ids).joins("JOIN host_compliance_summaries s ON s.host_id = host_vulnerability_evaluations.host_id")
                                 .pluck(:host_id, Arel.sql("s.vuln_evaluated"), at).to_h { |id, *rest| [ id, rest ] }
    end

    # findings: FleetFindings::Finding of any hosts.
    def self.rows(findings, active_only: false)
      ids = findings.map(&:host_id).uniq
      hosts = hosts(ids)
      evaluations = evaluations(ids)
      findings.filter_map do |f|
        name, hostname, enrollment_state = hosts[f.host_id]
        next if name.nil? || (active_only && enrollment_state != "active")

        evaluated, evaluated_at = evaluations.fetch(f.host_id, [ false, nil ])
        [ f.id, f.host_id, name, hostname, f.package, f.architecture, f.source, f.installed_version, f.fixed_version, f.advisory_id, AdvisoryCves.of(f.advisory_id, f.aliases), f.severity,
          f.state, f.resolution, VulnerabilityTriage.bucket_for(f.bucket), VulnerabilityTriage.rule_for(f.bucket_rule), f.kev, LISTENING[f.listener], f.pro_fix,
          f.first_seen_at, f.reopened_at, f.resolved_at, evaluated, evaluated_at ]
      end
    end

    def columns = COLUMNS
    def title = "Open findings"

    def batch(position)
      findings = FleetFindings.new(state: "active")
      page = findings.list(limit: SIZE, after: position || 0)
      Batch.new(rows: Findings.rows(findings.details(page), active_only: true), after: page.last&.last)
    end

    def gaps = { "not_evaluated" => HostComplianceSummary.where(enrollment_state: "active", vuln_evaluated: false).count }.select { |_, hosts| hosts.positive? }
  end
end
