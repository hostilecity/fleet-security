module Exports
  # The hosts of one CVE's answer that its page lists (FleetCveHosts): one row each, with its own open findings of the CVE.
  class CveHosts < Source
    SIZE = 1_000
    TITLES = { "affected" => "Hosts affected by", "not_known" => "Hosts not known to be affected or not by", "not_affected" => "Hosts not affected by", "last_known" => "Silent hosts, last known not affected by", "fixed" => "Hosts fixed for" }.freeze
    WORK = { "fix" => "update", "reboot" => "reboot", "kernel" => "new kernel", "part" => "update, for a part", "pro" => "fixed in Ubuntu Pro only", "ignorable" => "none", "none" => "no fix yet" }.freeze
    COLUMNS = %w[host_id host hostname distribution cve answer not_known_because last_known open_findings packages installed_versions fixed_versions remaining_work bucket known_exploited listening
                 decision decision_until fixed_at host_evaluated host_evaluated_at last_seen_at packages_reported_at silent package_report_old].freeze

    def self.filters = %i[cve hosts]

    def initialize(filters = {})
      super
      @cve_id = FleetCve.normalize(params[:cve]) or raise ActiveRecord::RecordNotFound, "no such CVE"
      @list = FleetCveHosts::LISTS.key?(params[:hosts]) ? params[:hosts] : "affected"
      @filters = { "cve" => @cve_id, "hosts" => @list }
    end

    def columns = COLUMNS
    def title = "#{TITLES.fetch(@list)} #{@cve_id}"
    def file_stem = "#{@cve_id.downcase}-#{@list.dasherize}-hosts"

    def batch(position)
      page = hosts.batch(@list, after: position || 0, limit: SIZE)
      ids = page.rows.map { |row| row.host.id }
      evidence = Evidence.load(ids)
      Batch.new(rows: page.rows.map { |row| values(row, evidence.fetch(row.host.id)) }, after: page.next)
    end

    # The hosts nothing can be said of, which a list of the affected or of the others leaves out.
    def gaps = host_gaps(not_known: @list == "not_known" ? Host.none : Host.where(id: hosts.ids("not_known")), **last_known_gaps(Host.where(id: hosts.ids(@list))))

    private

    def hosts = @hosts ||= FleetCveHosts.new(FleetCve.new(@cve_id))

    def values(row, evidence)
      host, findings = row.host, row.findings
      answer = findings.any? ? "affected" : (row.reason ? "not_known" : "not_affected")
      each = ->(name) { findings.map { |finding| finding.public_send(name) }.compact.uniq }
      [
        host.id, host.name, host.hostname, host.distribution_name, @cve_id, answer, row.reason, row.last_known?, findings.size, each.(:package), each.(:installed_version), each.(:fixed_version),
        WORK[row.work], row.bucket, known_exploited(findings), Findings::LISTENING[row.listener], decision(row.decision), row.decision&.expires_on, row.fixed_at, *evidence.to_a
      ]
    end

    # Not known of a finding that is not triaged yet.
    def known_exploited(findings)
      flags = findings.map(&:kev)
      return true if flags.include?(true)

      false unless flags.empty? || flags.include?(nil)
    end

    def decision(decision)
      return unless decision
      return "suspended" if decision.suspended?

      decision.expires_on < Date.current ? "past its last day" : decision.kind
    end
  end
end
