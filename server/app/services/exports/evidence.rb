module Exports
  # How old what is known of a host is, as every kind that says something of hosts has it in its rows. A host nothing was heard from
  # for over a day is silent, as on a CVE's page (FleetCve): its evaluation can be new, of packages that are not. One that is heard from can have an old package report all the same, by
  # that page's rule (FleetCve::REPORT_OLD_SQL).
  class Evidence < Data.define(:name, :hostname, :enrollment_state, :last_seen_at, :packages_reported_at, :silent, :report_old, :evaluated, :evaluated_at)
    # The columns every row about a host ends with.
    def self.columns = %w[host_evaluated host_evaluated_at last_seen_at packages_reported_at silent package_report_old]

    JOINS = <<~SQL.squish.freeze
      LEFT JOIN host_compliance_summaries s ON s.host_id = hosts.id LEFT JOIN host_vulnerability_evaluations hve ON hve.host_id = hosts.id
      LEFT JOIN host_package_sets p ON p.host_id = hosts.id LEFT JOIN host_liveness l ON l.host_id = hosts.id
    SQL
    NOT_EVALUATED = "NOT COALESCE(s.vuln_evaluated, false)".freeze

    def self.silent_sql(now) = ApplicationRecord.sanitize_sql_array([ FleetCve::SILENT_SQL, { silent_since: now - FleetCve::SILENT_AFTER } ])

    def self.report_max_age = Setting.vulnerability_badges[:report_max_age]
    def self.report_old_sql(now) = ApplicationRecord.sanitize_sql_array([ FleetCve::REPORT_OLD_SQL, { report_since: now - report_max_age } ])

    # { host id => Evidence }, in one statement.
    def self.load(ids, now: Time.current)
      return {} if ids.empty?

      # evaluated_at: when the findings were last checked, for a host that is not evaluated now too.
      Host.where(id: ids).joins(JOINS).pluck(:id, :name, :hostname, :enrollment_state, "l.last_seen_at", "p.received_at", Arel.sql(silent_sql(now)), Arel.sql(report_old_sql(now)), Arel.sql("COALESCE(s.vuln_evaluated, false)"),
                                             Arel.sql(HostVulnerabilityEvaluation.kept_from_sql("hve").fetch(:at))).to_h { |id, *values| [ id, new(*values) ] }
    end

    # The active hosts of a relation of hosts.
    def self.active(hosts) = Host.active.where(id: hosts).joins(JOINS)
    def self.silent(hosts, now: Time.current) = active(hosts).where(silent_sql(now))
    def self.report_old(hosts, now: Time.current) = active(hosts).where(report_old_sql(now)).where("p.received_at IS NOT NULL")
    def self.no_report(hosts) = active(hosts).where("p.received_at IS NULL")
    # Of a relation that active made: those that are silent, or have an old package report or none.
    def self.last_known(hosts, now: Time.current) = hosts.where(silent_sql(now)).or(hosts.where(report_old_sql(now)))
    def self.not_evaluated(hosts) = active(hosts).where(NOT_EVALUATED)

    # Whether the package report is old, nil when there is none yet: report_old holds for both, as on a CVE's page.
    def package_report_old = (report_old if packages_reported_at)

    def to_a = [ evaluated, evaluated_at, last_seen_at, packages_reported_at, silent, package_report_old ]
  end
end
