module OperatorApi
  module V1
    # What every answer about findings or packages says of the evidence behind it (API-FINDINGS #553, ADR 0041): when each host
    # was evaluated and the compliance read's caveats (HostComplianceRead), and how many hosts are not evaluated, so
    # a host with no findings in an answer is never taken for a safe one.
    module Evidence
      private

      # { host id => block }, for the hosts of one page.
      def host_evidence(host_ids, fleet)
        HostComplianceRead.for_hosts(host_ids, fleet:).transform_values do |read|
          { hostname: read.hostname, enrollment_state: read.enrollment_state, last_evaluated_at: iso(read.last_evaluated_at), **read.vulnerability_state.symbolize_keys }
        end.to_h { |id, block| [ id, { id:, **block } ] }
      end

      # The active hosts, how many are evaluated, and the caveats that hold for one of their distributions. One count over
      # the summaries.
      def fleet_evidence(fleet)
        rows = HostComplianceSummary.where(enrollment_state: "active").group(:distribution)
                                    .pluck(:distribution, Arel.sql("count(*)"), Arel.sql("count(*) FILTER (WHERE vuln_evaluated)"))
        hosts, evaluated = rows.sum { |row| row[1] }, rows.sum { |row| row[2] }
        { hosts:, evaluated:, not_evaluated: hosts - evaluated, caveats: fleet.caveats(rows.map(&:first) & Ecosystems.supported) }
      end

      # What CISA's catalog says of a listed CVE. null for a date or a use it does not give: not known, never no.
      def kev_json(entry) = { date_added: entry.date_added.iso8601, due_date: entry.due_date&.iso8601, known_ransomware: entry.ransomware }

      def iso(time) = time&.utc&.iso8601
    end
  end
end
