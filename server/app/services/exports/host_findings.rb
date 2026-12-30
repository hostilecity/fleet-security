module Exports
  # A host's findings in its Vulnerabilities tab's filters (HostFindingFilter), and a row without a finding when more may be open than they say
  # (Findings.host_row).
  class HostFindings < Source
    SIZE = 2_000
    DETAILS = FleetFindings::DETAILS.map { |name| "vulnerability_findings.#{name}" } + %w[advisories.advisory_id advisories.aliases advisories.severity]

    def self.filters = %i[host_id state severity q signal bucket debian triage pro_fix deadline]

    def initialize(filters = {})
      super
      @host = Host.find(params[:host_id])
      @state = HostFindingFilter::STATES.include?(params[:state]) ? params[:state] : "open"
      @filters = { "host_id" => @host.id.to_s, "state" => @state, "severity" => one_of(Advisory::SEVERITIES, :severity), "q" => params[:q]&.strip&.first(HostFindingFilter::QUERY_MAX).presence, **open_filters }.compact
    end

    def columns = Findings::COLUMNS
    def self.subject = "finding"
    def self.incomplete?(gaps) = Findings.incomplete?(gaps)
    def title = "#{{ 'open' => 'Open findings', 'resolved' => 'Resolved findings', 'all' => 'Findings' }.fetch(@state)} on #{@host.name}"

    def conditions
      [ ("Severity: #{params[:severity]}" if params[:severity]), ("Bucket: #{bucket_name}" if params[:bucket]), HostVulnerabilitiesHelper::SIGNAL_FILTERS[params[:signal]]&.upcase_first,
        ("No security update planned by Debian" if params[:debian]), ("Fix deferred or not planned by Ubuntu" if params[:triage]), ("Fix only in Ubuntu Pro" if params[:pro_fix]), (ApplicationController.helpers.deadline_filter_words(params[:deadline]) if params[:deadline]), ("Search: #{params[:q]}" if params[:q]) ].compact
    end

    def file_stem = [ "findings", slug(@host.name, @host.id), @state, ("filtered" if conditions.any?) ].compact.join("-")

    def batch(position)
      ids = scope
      ids = ids.where(VulnerabilityFinding.arel_table[:id].gt(position)) if position
      ids = ids.order(VulnerabilityFinding.arel_table[:id].asc).limit(SIZE + 1).pluck(VulnerabilityFinding.arel_table[:id])
      page = ids.first(SIZE)
      found = VulnerabilityFinding.with_details_of(VulnerabilityFinding.where(id: page), host_id: @host.id).joins(:advisory).pluck(*DETAILS).map { |values| FleetFindings::Finding.new(*values) }
      hosts = ids.size > SIZE ? [] : host_row
      Batch.new(rows: Findings.rows(found.sort_by(&:id)) + hosts, host_rows: hosts.size, after: (page.last if ids.size > SIZE))
    end

    def gaps
      gaps = host_gaps(**evidence_gaps(Host.where(id: @host.id)))
      undecided.positive? ? gaps.merge("undecided" => { "count" => undecided }) : gaps
    end

    def unknown?
      return true if params[:deadline] && !(deadlines.on? && (deadlines.worked_out? || params[:deadline] == "unknown"))

      HostFindingFilter.unknown?(signal: params[:signal], evidence: (evidence if params[:signal] == "listening"), signals: (Signals::Freshness.statuses if params[:signal]),
                                 triage: (triage_status if params[:debian] || params[:triage]), triaged: params[:debian] || params[:triage])
    end

    private

    def bucket_name = VulnerabilityTriage::BUCKET_NAMES.fetch(params[:bucket], "Not triaged yet")

    def host_row = [ Findings.host_row(@host.id, Evidence.load([ @host.id ]).fetch(@host.id), undecided:) ].compact

    # The open findings that are not in the file and that a filter cannot tell: one not triaged yet has no bucket and no known
    # exploited flag, and an advisory can have no vector or no score.
    def undecided = @undecided ||= @state == "resolved" ? 0 : scope(maybe: true).active.count - scope.active.count

    def one_of(values, name) = values.find { |value| value == params[name] }

    # The filters the tab applies to open findings: those of the signals and buckets under "All" too, the others only under "Open".
    def open_filters
      return {} if @state == "resolved"

      filters = { "signal" => one_of(HostFindingFilter::SIGNALS, :signal), "bucket" => one_of(HostTriageSections::BUCKETS, :bucket) }
      return filters if @state == "all"

      filters.merge("debian" => one_of(%w[no_dsa], :debian), "triage" => one_of([ HostFindingFilter::UBUNTU_CHIP ], :triage), "pro_fix" => one_of([ HostFindingFilter::PRO_FIX ], :pro_fix), "deadline" => one_of(HostFindingDeadlines::FILTERS.keys, :deadline))
    end

    # maybe: with the open findings of which it is not known whether they match.
    def scope(maybe: false)
      scope = HostFindingFilter.findings(@host.id, details: params[:debian] || params[:triage])
      scope = HostFindingFilter.matching(scope, state: @state, severity: params[:severity], query: params[:q])
      scope = maybe(scope, HostFindingFilter.with_signal(scope, params[:signal], evidence), HostFindingFilter::SIGNAL_UNKNOWN[params[:signal]], maybe) if params[:signal]
      scope = maybe(scope, in_bucket(scope), "vulnerability_findings.bucket IS NULL", maybe) if params[:bucket]
      scope = maybe(scope, scope.where(HostFindingFilter::PRO_FIX_WHERE), "vulnerability_findings.bucket IS NULL", maybe) if params[:pro_fix]
      scope = by_deadline(scope, maybe) if params[:deadline]
      params[:debian] || params[:triage] ? by_distribution_triage(scope) : scope
    end

    def deadlines = @deadlines ||= HostFindingDeadlines.new(@host)

    # Of a finding not triaged yet neither is known, and one whose deadline is not known may be overdue.
    def by_deadline(scope, maybe)
      kept = deadlines.filter(scope, params[:deadline])
      return kept unless maybe

      kept = kept.or(deadlines.filter(scope, "unknown")) if params[:deadline] == "overdue"
      kept.or(scope.where("vulnerability_findings.bucket IS NULL"))
    end

    def maybe(scope, kept, unknown, maybe) = maybe && unknown ? kept.or(scope.where(unknown)) : kept

    def release = @release ||= DebianTriage::Releases.tracker_release(@host.inventory&.stable&.dig("os"))
    def triage_status
      wanted = [ params[:debian] ? DebianTriage::TRACKER : UbuntuTriage::TRACKER, release&.last ]
      @triage_status ||= DebianTriage::Freshness.statuses.find { |status| [ status.tracker, status.release ] == wanted } if release&.first == wanted.first
    end

    def by_distribution_triage(scope)
      options = { release: release.last, status: triage_status }
      return FindingTriage.no_dsa(scope, **options) if params[:debian]

      FindingTriage.deferred_or_ignored(scope, **options, profile: HostVulnerabilityEvaluation.where(host_id: @host.id).pick(:ecosystem))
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
