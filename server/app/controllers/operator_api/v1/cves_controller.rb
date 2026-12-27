module OperatorApi
  module V1
    # GET /cves/:id (API-FINDINGS #553, ADR 0041, FR-6.4): whether the fleet is affected by a CVE, why, what fixes it, and a page
    # of the hosts with one of the three answers (FleetCve). An id no advisory names is no 404: the answer is not_known.
    class CvesController < BaseController
      include ListParameters
      include Evidence

      requires_scope "findings:read", :show

      def show
        query = list_query("answer", "limit", "cursor")
        cve_id = cve_parameter(params[:id])
        answer = choice(query, "answer", FleetCve::ANSWERS) || "affected"
        limit = limit_parameter(query)
        request_key = [ "cve", cve_id, answer ]
        after = query.key?("cursor") ? Cursor.decode(query["cursor"], "page", request_key, { "i" => :integer }, parameter: "cursor")["i"] : 0

        fleet = HostComplianceRead::Fleet.load
        cve = FleetCve.new(cve_id, report_max_age: fleet.report_max_age)
        summary = cve.summary
        hosts = cve.hosts(answer:, limit: limit + 1, after:)
        evidence = host_evidence(hosts.first(limit).map(&:host_id), fleet)
        render json: {
          cve_id:, answer: summary.answer, not_known_because: summary.unknown.map { |code, count| { code:, hosts: count } },
          counts: summary.to_h.slice(:hosts, :affected, :not_affected, :not_known, :open_findings, :resolved_findings),
          not_affected_besides: cve.besides.map { |code, count| { code:, hosts: count } },
          **facts(cve, fleet),
          data: cve.data.map { |source| { ecosystem: source.ecosystem, updated_at: iso(source.updated_at), stale: source.stale, unreadable_records: source.unreadable } },
          caveats: fleet_evidence(fleet)[:caveats],
          hosts: hosts.first(limit).filter_map { |host| host_json(host, evidence[host.host_id]) },
          next_cursor: (Cursor.encode("page", request_key, { "i" => hosts[limit - 1].host_id }) if hosts.size > limit)
        }
      end

      private

      def facts(cve, fleet)
        {
          severity: cve.severity,
          # Never "not exploited" from a catalog that was never imported.
          known_exploited: cve.kev ? true : (false unless fleet.signals.fetch(Signals::KEV).never?),
          kev: cve.kev && { date_added: cve.kev.date_added.iso8601, due_date: cve.kev.due_date&.iso8601, known_ransomware: cve.kev.known_ransomware },
          epss: cve.epss && { score: cve.epss.score.to_f, percentile: cve.epss.percentile.to_f, score_date: cve.epss.score_date.iso8601 },
          advisories: cve.advisories.map { |advisory| advisory_json(advisory, cve.packages.fetch(advisory.id, [])) },
          advisories_truncated: cve.packages_cut?
        }
      end

      def advisory_json(advisory, packages)
        {
          id: advisory.advisory_id, severity: advisory.severity, published_at: iso(advisory.published_at), modified_at: iso(advisory.modified_at),
          withdrawn_at: iso(advisory.withdrawn_at),
          packages: packages.map { |p| { ecosystem: p.ecosystem, source_package: p.package, fixed_version: p.fixed_version, ubuntu_pro_pocket: p.pocket } }
        }
      end

      def host_json(host, evidence)
        evidence && { **evidence, answer: host.answer, not_known_because: host.reason, open_findings: host.open_findings, resolved_findings: host.resolved_findings }
      end
    end
  end
end
