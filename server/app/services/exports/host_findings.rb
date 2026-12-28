module Exports
  # A host's findings in its Vulnerabilities tab's filters (HostFindingFilter).
  class HostFindings < Source
    SIZE = 2_000
    DETAILS = FleetFindings::DETAILS.map { |name| "vulnerability_findings.#{name}" } + %w[advisories.advisory_id advisories.aliases advisories.severity]

    def self.filters = %i[host_id state severity q signal bucket debian triage pro_fix]

    def initialize(filters = {})
      super
      @host = Host.find(params[:host_id])
      @state = HostFindingFilter::STATES.include?(params[:state]) ? params[:state] : "open"
      @filters = { "host_id" => @host.id.to_s, "state" => @state, "severity" => one_of(Advisory::SEVERITIES, :severity), "q" => params[:q]&.strip&.first(HostFindingFilter::QUERY_MAX).presence, **open_filters }.compact
    end

    def columns = Findings::COLUMNS
    def title = "#{{ 'open' => 'Open findings', 'resolved' => 'Resolved findings', 'all' => 'Findings' }.fetch(@state)} on #{@host.name}"
    def conditions = filters.except("host_id", "state")
    def file_stem = [ "findings", slug(@host.name, @host.id), @state, ("filtered" if conditions.any?) ].compact.join("-")

    def batch(position)
      ids = scope
      ids = ids.where(VulnerabilityFinding.arel_table[:id].gt(position)) if position
      ids = ids.order(VulnerabilityFinding.arel_table[:id].asc).limit(SIZE + 1).pluck(VulnerabilityFinding.arel_table[:id])
      page = ids.first(SIZE)
      found = VulnerabilityFinding.with_details_of(VulnerabilityFinding.where(id: page), host_id: @host.id).joins(:advisory).pluck(*DETAILS).map { |values| FleetFindings::Finding.new(*values) }
      Batch.new(rows: Findings.rows(found.sort_by(&:id)), after: (page.last if ids.size > SIZE))
    end

    def gaps = Findings.evaluations([ @host.id ])[@host.id]&.first ? {} : { "not_evaluated" => 1 }

    private

    def one_of(values, name) = values.find { |value| value == params[name] }

    # The filters the tab applies to open findings: those of the signals and buckets under "All" too, the others only under "Open".
    def open_filters
      return {} if @state == "resolved"

      filters = { "signal" => one_of(HostFindingFilter::SIGNALS, :signal), "bucket" => one_of(HostTriageSections::BUCKETS, :bucket) }
      return filters if @state == "all"

      filters.merge("debian" => one_of(%w[no_dsa], :debian), "triage" => one_of([ HostFindingFilter::UBUNTU_CHIP ], :triage), "pro_fix" => one_of([ HostFindingFilter::PRO_FIX ], :pro_fix))
    end

    def scope
      scope = HostFindingFilter.findings(@host.id, details: params[:q] || params[:debian] || params[:triage])
      scope = HostFindingFilter.matching(scope, state: @state, severity: params[:severity], query: params[:q])
      scope = HostFindingFilter.with_signal(scope, params[:signal], evidence) if params[:signal]
      scope = in_bucket(scope) if params[:bucket]
      scope = scope.where(HostFindingFilter::PRO_FIX_WHERE) if params[:pro_fix]
      params[:debian] || params[:triage] ? by_distribution_triage(scope) : scope
    end

    def by_distribution_triage(scope)
      _, release = DebianTriage::Releases.tracker_release(@host.inventory&.stable&.dig("os"))
      status = release && DebianTriage::Freshness.statuses.find { |each| each.release == release }
      scope = FindingTriage.no_dsa(scope, release:, status:) if params[:debian]
      scope = FindingTriage.deferred_or_ignored(scope, release:, status:, profile: HostVulnerabilityEvaluation.where(host_id: @host.id).pick(:ecosystem)) if params[:triage]
      scope
    end

    # A bucket narrows the open findings; the tab's "All" lists the resolved ones beside. While none is triaged yet the tab lists
    # them all, whatever bucket was asked for.
    def in_bucket(scope)
      open = VulnerabilityFinding.where(host_id: @host.id).active
      return scope if open.where(bucket: nil).exists? && !open.where.not(bucket: nil).exists?

      scope.where("vulnerability_findings.state = 'resolved' OR vulnerability_findings.bucket IS NOT DISTINCT FROM ?", VulnerabilityTriage::BUCKETS[params[:bucket]])
    end

    def evidence = @evidence ||= VulnerabilityTriage::HostFacts.listener_evidence(@host.id)
  end
end
