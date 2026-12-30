module Deadlines
  # What can be said of the deadlines of some findings now (SLA-POLICY #551, ADR 0051), for a page of the operator API and
  # the pages to come. The day it is due is stored; whether that can be relied on is asked here, each time:
  #
  # - overdue: its day has passed. Also said on old data, which could only have got worse.
  # - due: its day is to come, and everything that says so is known and recent.
  # - unknown: its day has not passed, or may have, and something behind it is not known; reason says what. Never shown as on time.
  # - none: it has no deadline; reason says why.
  # - met, missed: how the last deadline of a resolved finding ended.
  # Without a policy there is nothing to say (nil), and nothing for a finding that resolved before it had a deadline.
  class State
    # The reasons of unknown, the first that holds first, then those of none.
    UNKNOWN = %w[not_worked_out host_not_evaluated package_report_old advisory_data_stale start_not_known known_exploited_data_stale].freeze
    NONE = %w[no_fix not_needed no_days retired].freeze
    # Those about the data itself, which also leave open whether there is a fix.
    DATA = %w[host_not_evaluated package_report_old advisory_data_stale].freeze
    # The host's caveats (HostComplianceRead) that make its deadlines unknown.
    CAVEATS = { "not_evaluated" => "host_not_evaluated", "distribution_not_in_profile" => "host_not_evaluated", "package_report_old" => "package_report_old",
                "advisory_data_stale" => "advisory_data_stale", "package_report_pending" => "not_worked_out", "retriage_queued" => "not_worked_out" }.freeze
    FIX = VulnerabilityTriage::BUCKETS.fetch("fix")

    Answer = Data.define(:state, :reason, :deadline) do
      def initialize(state:, reason: nil, deadline: nil) = super
    end

    # findings: with id, host_id, state, bucket, fixed_version, kev and severity. caveats: { host id => its caveats' codes }.
    def initialize(findings, caveats:, now: Time.current)
      @policy = DeadlinePolicy.current or return
      @now = now
      @caveats = caveats
      @exploited_stale = Deadlines.exploited_stale?(now:)
      hosts = findings.map(&:host_id).uniq
      @hosts = Host.where(id: hosts).pluck(:id, :tags, :enrollment_state).to_h { |id, *rest| [ id, rest ] }
      @worked_out = HostDeadlines.where(host_id: hosts, policy_id: @policy.id).pluck(:host_id).to_set
      @queued = DeadlineQueueEntry.waiting.where(host_id: hosts).distinct.pluck(:host_id).to_set
      @listed = listed(findings)
      active, resolved = findings.partition { |finding| finding.state != "resolved" }
      @open = FindingDeadline.open.where(finding_id: findings.map(&:id)).index_by(&:finding_id)
      @ended = resolved.empty? ? {} : FindingDeadline.where(finding_id: resolved.map(&:id)).where.not(ended_at: nil).order(:id).index_by(&:finding_id)
      @answers = [ *active.map { |f| [ f.id, active(f) ] }, *resolved.map { |f| [ f.id, resolved(f) ] } ].to_h
    end

    def [](finding) = @policy && @answers[finding.id]

    private

    def active(finding)
      deadline = @open[finding.id] if @worked_out.include?(finding.host_id)
      return Answer.new(state: "overdue", deadline:) if deadline && deadline.due_at < @now

      tags, enrollment = @hosts.fetch(finding.host_id)
      return Answer.new(state: "none", reason: "retired") if enrollment == "retired"
      return Answer.new(state: "unknown", reason: "not_worked_out") if finding.bucket.nil?
      return without_fix(finding) unless finding.bucket == FIX

      term = @policy.term_for(tags:, severity: severity(finding), known_exploited: finding.kev)
      reason = unknown(finding, deadline, tags, term)
      return Answer.new(state: reason ? "unknown" : "none", reason: reason || "no_days") unless term

      Answer.new(state: reason ? "unknown" : "due", reason:, deadline:)
    end

    # Selected with the finding, or its advisory's.
    def severity(finding) = finding.respond_to?(:severity) ? finding.severity : finding.advisory.severity

    # On old data there may be a fix by now. An Ignorable finding can have one that the host does not need.
    def without_fix(finding)
      reason = UNKNOWN.find { |code| DATA.include?(code) && because(finding).include?(code) }
      return Answer.new(state: "unknown", reason:) if reason

      Answer.new(state: "none", reason: finding.fixed_version && finding.bucket == VulnerabilityTriage::BUCKETS["ignorable"] ? "not_needed" : "no_fix")
    end

    def resolved(finding)
      return Answer.new(state: "unknown", reason: "not_worked_out") if @open[finding.id]

      deadline = @ended[finding.id] or return
      Answer.new(state: deadline.outcome, deadline:)
    end

    def because(finding) = @caveats.fetch(finding.host_id, []).filter_map { |code| CAVEATS[code] }

    # Why the day of a finding with a fix cannot be relied on, or nil. Without days only CISA's list can give it some.
    def unknown(finding, deadline, tags, term)
      sooner = !finding.kev && @policy.terms_for(tags)["known_exploited"]&.then { |exploited| term.nil? || exploited.days < term.days }
      found = []
      found << "not_worked_out" if (term && deadline.nil?) || (sooner && @listed.include?(finding.id))
      found << "known_exploited_data_stale" if sooner && @exploited_stale
      if term || found.any?
        found.concat(because(finding))
        found << "not_worked_out" if @queued.include?(finding.host_id)
        found << "start_not_known" unless deadline.nil? || deadline.start_exact
      end
      UNKNOWN.find { |reason| found.include?(reason) }
    end

    # The findings that CISA's list names and whose flag does not say so yet. Of an old list nothing is said.
    def listed(findings)
      return Set.new if @exploited_stale || !@policy.exploited_days?

      ids = findings.filter_map { |finding| finding.id if finding.bucket == FIX && !finding.kev }
      VulnerabilityFinding.joins(:advisory).where(id: ids).where(LISTED_SQL).pluck(:id).to_set
    end
  end
end
