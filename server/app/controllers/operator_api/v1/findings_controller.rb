module OperatorApi
  module V1
    # Vulnerability findings (API-FINDINGS #553, ADR 0041, FR-6.7): the fleet's (GET /findings) and one host's
    # (GET /hosts/:id/findings), any host, retired included. FleetFindings reads them; docs/api/operator/README.md
    # ("Findings") is the contract.
    #
    # - Without updated_since: every finding the filters keep, by id. The last page gives updated_since.
    # - With it: the findings changed or deleted since, in the order they changed (FindingChanges). Only filters a change
    #   cannot move a finding out of are taken (FOLLOWED): a finding that left the filter would otherwise be missed.
    #
    # Read order: the fleet-wide reasons, the page's keys, the hosts' evidence, then the findings, so what commits in
    # between leaves a newer finding beside an older reason or time, never the reverse (as HostComplianceRead).
    class FindingsController < BaseController
      include ListParameters
      include Evidence

      FILTERS = %w[state bucket severity known_exploited cisa_due_before overdue package cve].freeze
      FOLLOWED = %w[package].freeze
      PARAMETERS = [ *FILTERS, "limit", "cursor", "updated_since" ].freeze
      LISTENING = { 1 => "loopback", 2 => "network" }.freeze

      requires_scope "findings:read", :index, :host

      def index
        fleet, page, findings = read
        hosts = page.host_ids
        render json: { fleet: fleet_evidence(fleet), hosts: @evidence.values_at(*hosts).compact, **listed(page, findings) }
      end

      def host
        host_id = params[:id].to_i
        raise OperatorApi::NotFound unless Host.exists?(host_id)

        _, page, findings = read(host_id)
        render json: { host: @evidence.fetch(host_id), **listed(page, findings) }
      end

      private

      # [the fleet-wide reasons, the page, its findings], with @evidence for its hosts, or for the one host.
      def read(host_id = nil)
        query = list_query(*PARAMETERS)
        limit = limit_parameter(query)
        filters = filters(query)
        @request_key = [ "findings", host_id, query.slice(*FILTERS).merge(filters.slice("cve")).sort ]
        followed = (query.keys & FILTERS) - FOLLOWED
        @followable = followed.empty?
        if query.key?("updated_since") && !@followable
          raise OperatorApi::InvalidRequest.new("#{followed.first} cannot be used with updated_since: a finding that no longer matches it would be missed. " \
                                                "Leave it out and filter what you receive.")
        end

        filters["advisory_ids"] = FleetCve.advisory_ids(filters.delete("cve")) if filters.key?("cve")
        source = FleetFindings.new(host_id:, **filters.symbolize_keys)
        fleet = HostComplianceRead::Fleet.load
        page = query.key?("updated_since") ? changes(source, query, limit) : list(source, query, limit)
        @evidence = host_evidence(host_id ? [ host_id ] : page.host_ids, fleet)
        [ fleet, page, source.details(page, upto: (page.position if query.key?("updated_since"))) ]
      end

      def filters(query)
        {
          "state" => choice(query, "state", FleetFindings::STATES.keys), "bucket" => choice(query, "bucket", FleetFindings::BUCKETS.keys),
          "severity" => choice(query, "severity", Advisory::SEVERITIES), "known_exploited" => flag(query, "known_exploited"),
          "cisa_due_before" => day_parameter(query, "cisa_due_before"),
          "overdue" => overdue_parameter(query),
          "package" => package_parameter(query), "cve" => (cve_parameter(query["cve"]) if query.key?("cve"))
        }.compact
      end

      # overdue=true, and nothing else: what it leaves out is not all on time. Without a policy an empty list would read as if
      # nothing were overdue, so it is refused.
      def overdue_parameter(query)
        return unless query.key?("overdue")

        invalid!("overdue must be true. A finding it leaves out is not known to be on time.") unless query["overdue"] == "true"
        DeadlinePolicy.current ? true : raise(OperatorApi::InvalidRequest.new("No deadlines are set on this server, so nothing can be overdue."))
      end

      # A page by id. The place to follow changes from is the first page's: what changes while the client reads on is above
      # it, so it is read again with updated_since rather than missed. So is what changed just before, while an older
      # transaction was open: a repeat the contract allows.
      def list(source, query, limit)
        cursor = query.key?("cursor") ? Cursor.decode(query["cursor"], "page", @request_key, { "m" => :integer, "t" => :integer, "e" => :text, "i" => :integer }, parameter: "cursor") : nil
        page = source.list(limit:, after: cursor ? cursor["i"] : 0)
        @start = { "m" => cursor ? cursor["m"] : page.position, "t" => cursor ? cursor["t"] : Time.current.to_i, "e" => page.epoch }
        still_known!(cursor, page) if cursor
        @next_cursor = page.last && Cursor.encode("page", @request_key, @start.merge("i" => page.last.last))
        page
      end

      # A page of what changed. The first one fixes where the answer ends (u), so it ends however fast findings change.
      def changes(source, query, limit)
        since = Cursor.decode(query["updated_since"], "changes", @request_key, { "m" => :integer, "t" => :integer, "e" => :text }, parameter: "updated_since")
        cursor = query.key?("cursor") ? Cursor.decode(query["cursor"], "more", @request_key, { "m" => :integer, "t" => :integer, "e" => :text, "u" => :integer, "x" => :integer, "i" => :integer }, parameter: "cursor") : nil
        invalid!("cursor belongs to a request with another updated_since.") if cursor && cursor["m"] != since["m"]

        page = source.changes(since: since["m"], limit:, upto: cursor && cursor["u"], after: cursor&.values_at("x", "i"))
        still_known!(since, page)
        # The time moves on with the position only: while a long transaction holds that back, the deletions behind it age.
        time = if cursor then cursor["t"] else page.position == since["m"] ? since["t"] : Time.current.to_i end
        @start = { "m" => page.position, "t" => time, "e" => page.epoch }
        tx, id = page.last
        @next_cursor = page.last && Cursor.encode("more", @request_key, { "m" => since["m"], "t" => time, "e" => page.epoch, "u" => page.position, "x" => tx, "i" => id })
        page
      end

      # Refuses a position from another history of the database, one this one has not reached, and one too old for the
      # deletions since to be known (FindingChanges).
      def still_known!(values, page)
        return if values["e"] == page.epoch && values["m"] <= page.position && values["t"] > (Time.current - FindingChanges::FOLLOWED_FOR).to_i

        raise OperatorApi::ResyncRequired
      end

      def listed(page, findings)
        cves = findings.to_h { |finding| [ finding.id, AdvisoryCves.of(finding.advisory_id, finding.aliases) ] }
        kev = KevEntry.where(cve_id: cves.values.flatten.uniq).index_by(&:cve_id)
        deadlines = Deadlines::State.new(findings, caveats: @evidence.transform_values { |host| host[:caveats].map { |caveat| caveat["code"] } })
        {
          findings: findings.map { |finding| finding_json(finding, cves.fetch(finding.id), kev, deadlines[finding]) },
          deleted: page.deleted.map { |key| { id: key.id, host_id: key.host_id } },
          changes_waiting: page.waiting,
          next_cursor: @next_cursor,
          updated_since: (Cursor.encode("changes", @request_key, @start) if @next_cursor.nil? && @followable)
        }
      end

      def finding_json(f, cve_ids, kev, deadline)
        {
          id: f.id, host_id: f.host_id, advisory_id: f.advisory_id, cve_ids:, severity: f.severity,
          package: f.package, architecture: f.architecture, source_package: f.source, installed_version: f.installed_version, fixed_version: f.fixed_version,
          state: f.state, resolution: f.resolution, first_seen_at: iso(f.first_seen_at), resolved_at: iso(f.resolved_at), reopened_at: iso(f.reopened_at),
          updated_at: iso(f.updated_at), bucket: VulnerabilityTriage.bucket_for(f.bucket), rule: VulnerabilityTriage.rule_for(f.bucket_rule),
          known_exploited: f.kev, kev: kev.values_at(*cve_ids).compact.map { |entry| { cve_id: entry.cve_id, **kev_json(entry) } },
          listening: LISTENING[f.listener], needs_ubuntu_pro: f.pro_fix,
          deadline: deadline && deadline_json(deadline)
        }
      end

      # What Deadlines::State says of it, with the stored deadline it is about, null where there is none.
      def deadline_json(answer)
        d = answer.deadline
        { state: answer.state, reason: answer.reason, due_at: iso(d&.due_at), counted_from: iso(d&.started_at), counted_from_exact: d&.start_exact, days: d&.days, term: d&.term, tag: d&.tag,
          overdue_since: iso(d&.overdue_since), ended_at: iso(d&.ended_at) }
      end
    end
  end
end
