module OperatorApi
  module V1
    # GET /hosts/:id/packages (API-FINDINGS #553, ADR 0041, FR-2.3): the host's installed packages as its latest package report
    # gave them, by name and architecture. Any host, retired included. Each page is of one package set, which never changes
    # (ADR 0028): the cursor names it, and once the host has another the client starts again (409 resync_required), so two
    # lists are never mixed.
    class PackagesController < BaseController
      include ListParameters
      include Evidence

      # The compliance read's caveats that are about what is installed and where it comes from, with their meaning there.
      CAVEATS = %w[distribution_not_in_profile snaps_installed apt_sources_outside_baseline vendor_packages_untracked baseline_unknown package_report_old].freeze
      SUPERSEDED = HostEvidence.superseded_sql(host_id: "hosts.id", state: "hosts.enrollment_state", times: %w[host_package_sets.received_at]).freeze

      requires_scope "packages:read", :index

      def index
        query = list_query("name", "source", "architecture", "limit", "cursor")
        limit = limit_parameter(query)
        filters = %w[name source architecture].to_h { |name| [ name, package_parameter(query, name) ] }.compact
        host_id = params[:id].to_i
        request_key = [ "packages", host_id, filters.sort ]
        cursor = query.key?("cursor") ? Cursor.decode(query["cursor"], "page", request_key, { "s" => :integer, "n" => :text, "a" => :text }, parameter: "cursor") : nil

        fleet = HostComplianceRead::Fleet.load
        exists, set_id, manager, superseded, count, skipped = Host.where(id: host_id).joins("LEFT JOIN host_package_sets ON host_package_sets.host_id = hosts.id")
          .pick(Arel.sql("true"), *%w[package_set_id manager].map { |name| Arel.sql("host_package_sets.#{name}") }, Arel.sql(SUPERSEDED), Arel.sql("host_package_sets.package_count"),
                Arel.sql("jsonb_array_length(host_package_sets.skipped)"))
        raise OperatorApi::NotFound unless exists

        known = !superseded && !set_id.nil? && manager != "unsupported"
        raise OperatorApi::ResyncRequired if cursor && !(known && cursor["s"] == set_id)

        rows = known ? packages(set_id, filters, cursor, limit + 1) : []
        page = rows.first(limit)
        render json: {
          host: evidence(host_id, fleet), known:, not_known_because: (reason(set_id, manager, superseded) unless known), unreadable: manager == "unreadable",
          package_count: (count if known), skipped_count: (skipped if known),
          packages: (page.map { |name, architecture, version, source| { name:, architecture:, version:, source_package: source || name } } if known),
          next_cursor: (Cursor.encode("page", request_key, { "s" => set_id, "n" => page.last[0], "a" => page.last[1] }) if rows.size > limit)
        }
      end

      private

      def packages(set_id, filters, cursor, take)
        scope = PackageChunkEntry.where(package_chunk_id: PackageStore.chunk_ids_of(set_id))
        scope = scope.where(filters.slice("name", "architecture")) if filters.any?
        scope = scope.where("COALESCE(source, name) = ?", filters["source"]) if filters["source"]
        scope = scope.where("(name, architecture) > (?, ?)", cursor["n"], cursor["a"]) if cursor
        scope.order(:name, :architecture).limit(take).pluck(:name, :architecture, :version, :source)
      end

      def reason(set_id, manager, superseded)
        return "reenrolled" if superseded
        return "unsupported_package_manager" if manager == "unsupported"

        manager == "unreadable" ? "package_database_unreadable" : "no_package_report" if set_id.nil?
      end

      def evidence(host_id, fleet)
        block = host_evidence([ host_id ], fleet).fetch(host_id)
        block.slice(:id, :hostname, :enrollment_state, :package_report_received_at).merge(caveats: block[:caveats].select { |caveat| CAVEATS.include?(caveat["code"]) })
      end
    end
  end
end
