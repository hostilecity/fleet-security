module OperatorApi
  module V1
    # GET /hosts/:id/cis-results (API-FINDINGS #553, ADR 0041, FR-2.2): the host's result for each CIS-aligned rule, by rule key,
    # from the rows the compliance read counts and with its evaluated flag, times and caveats (HostComplianceRead). Any
    # host, retired included. As there, never a rule's text or what a fact was: keys, results and why one was not
    # reached; a failure an exception covers is marked (ADR 0044). The host by its id: its name is hosts:read's. A host that is not evaluated has no results (null), never a list that reads as complete.
    class CisResultsController < BaseController
      include ListParameters
      include Evidence

      RESULTS = %w[pass fail not_readable not_applicable not_evaluated].freeze
      SEVERITIES = FleetCompliance::CIS_SEVERITIES

      requires_scope "compliance:read", :index

      def index
        query = list_query("result", "severity", "limit", "cursor")
        limit = limit_parameter(query)
        result, severity = choice(query, "result", RESULTS), choice(query, "severity", SEVERITIES)
        request_key = [ "cis-results", params[:id].to_i, result, severity ]
        after = query.key?("cursor") ? Cursor.decode(query["cursor"], "page", request_key, { "n" => :text }, parameter: "cursor")["n"] : nil

        host = Host.select(:id, :first_seen_at, :enrollment_state).find_by(id: params[:id]) or raise OperatorApi::NotFound
        distribution, summary, rows = HostComplianceRead.new(host).cis_part
        excepted = summary["excepted_rules"].to_a
        results = rows.map { |rule, row| result_json(rule, row, excepted) } # bounded by the number of rules
        results.select! { |row| (result.nil? || row[:result] == result) && (severity.nil? || row[:severity] == severity) }
        rest = results.sort_by { |row| row[:rule] }.drop_while { |row| after && row[:rule] <= after }
        render json: {
          host: { id: host.id, enrollment_state: host.enrollment_state, distribution: },
          **summary.slice("evaluated", "evaluated_at", "config_report_received_at", "score", "caveats"),
          results: (rest.first(limit) if summary["evaluated"]),
          next_cursor: (Cursor.encode("page", request_key, { "n" => rest[limit - 1][:rule] }) if summary["evaluated"] && rest.size > limit)
        }
      end

      private

      # The severity and version are of the rule version that gave the result, as the Configuration tab shows them.
      def result_json(rule, row, excepted)
        version = row&.cis_rule_version || rule.current_version
        { rule: rule.key, rule_version: version.version, severity: version.severity, result: row&.result || "not_evaluated", excepted: excepted.include?(rule.key), reason: row&.reason,
          evaluated_at: iso(row&.evaluated_at), changed_at: (iso(row.changed_at) if row.is_a?(CisResult)) }
      end
    end
  end
end
