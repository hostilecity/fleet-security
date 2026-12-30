# The set-up steps in the overview's place on a new server (UX-FIRSTRUN #545, FR-6.3; approved mockup docs/mockups/enterprise/first-run.html):
# advisory data, the starter checks, the first agent, its first report, and the operator's own second factor.
#
# Each step's state is what the server has, never what was pressed, so it is the same for everyone who signs in, but for the second
# factor, which is each operator's own. A step is
# - done: what it is for is there;
# - going: it runs by itself now (an import, an agent's first report), and nothing is to be done but wait;
# - now: the first of the others; or later.
#
# The steps end for everyone with the first host evaluated, for good: a fleet that is no longer evaluated, or whose hosts were all retired,
# is not a new server, and its overview says what is wrong. An operator can put them away before that.
#
# On a server with an evaluated host, or for an operator who put them away, for? asks the database nothing.
class FirstRun
  KEYS = %i[advisories checks agent report second_factor].freeze
  # How long an import that was started may show nothing before it is no longer said to run: longer than Ubuntu's 30 minutes and its retries.
  IMPORT_MAX = 1.hour
  # How long after it joined a host is waited for: an agent reports within minutes of starting.
  REPORT_MAX = 1.hour
  # Why a host is not evaluated while its agent has not reported all of it yet.
  NOT_REPORTED = [ nil, HostEvidence::REASON, "no_inventory", "no_package_report" ].freeze

  # why: what the step says besides its state (FirstRunHelper).
  Step = Data.define(:key, :state, :why) do
    def done? = state == :done
    def going? = state == :going
    def now? = state == :now
  end

  class << self
    # The steps for this operator, or nil when the overview is to be shown.
    def for(operator, overview:)
      return if operator.set_up_dismissed_at || overview.totals.evaluated.positive? || over?

      new(operator, overview:)
    end

    # Whether a host was ever evaluated here: now, before it stopped being (its findings are then kept), or on a day that was counted.
    def over?
      HostVulnerabilityEvaluation.where(state: "evaluated").or(HostVulnerabilityEvaluation.where.not(kept_from_at: nil)).exists? ||
        VulnerabilityDailyTotal.where("hosts_evaluated > 0").exists?
    end
  end

  attr_reader :overview, :now

  def initialize(operator, overview:)
    @operator = operator
    @overview = overview
    @now = overview.now
  end

  def steps
    @steps ||= begin
      found = KEYS.map { |key| Step.new(key, *send(key)) }
      first = found.find { |step| step.state.nil? }
      found.map { |step| step.state ? step : step.with(state: step == first ? :now : :later) }
    end
  end

  # ---- What the steps are about, for their words ----

  # The distributions this server gets advisories for: those whose feed is on or whose data is there, or every one when there is neither.
  def advisory_statuses = @advisory_statuses ||= freshness.select { |status| !status.never? || feed_on?(status) }.presence || freshness
  def advisories_missing = advisory_statuses.select(&:never?)
  def advisories_failed = advisories_missing.select { |status| import_state(status) == :failed }

  # { profile of the fleet => enabled rules for it }.
  def checks_by_profile
    @checks_by_profile ||= begin
      applies = CisRule.enabled.joins(:current_version).pluck("cis_rule_versions.applies_to")
      Ecosystems::TABLE.to_h { |(id, version), profile| [ profile, applies.count { |platforms| CisRules::Evaluator.applies?(platforms, { "id" => id, "version_id" => version }) } ] }
    end
  end

  def checks_enabled = @checks_enabled ||= CisRule.enabled.count
  def hosts = overview.hosts
  # The first host that joined, for the words: one host is what a first run has.
  def host = @host ||= Host.active.order(:id).first
  def awaiting = @awaiting ||= OnboardingRequest.awaiting(now).count
  def release? = AgentRelease.current.present? # as the install page asks

  private

  def freshness = @freshness ||= Advisories::Freshness.statuses(now:, refused: false)
  def feed_on?(status) = Advisories::Feeds.for(Ecosystems.feed(status.ecosystem)).configured?

  # Done when every distribution has its data. A feed that is turned off is not waited for once another's data is there.
  def advisories
    return [ :done, nil ] if advisories_missing.empty?
    return [ nil, :no_feed ] if advisories_missing.none? { |status| feed_on?(status) }

    return [ nil, :failed ] if advisories_failed.any?

    advisories_missing.all? { |status| import_state(status) == :going } ? [ :going, nil ] : [ nil, nil ]
  end

  # What became of the last refresh of a distribution's feed: :going, :failed, or nil when there was none that says anything.
  def import_state(status) = (@import_states ||= Hash.new { |states, feed| states[feed] = last_import(feed) })[Ecosystems.feed(status.ecosystem)]

  def last_import(feed)
    last = AdvisoryImport.where(origin: "feed", feed:).order(id: :desc).first
    started = AdvisoryRefreshAttempt.where(feed:).maximum(:started_at)
    return :going if started && started > now - IMPORT_MAX && (last.nil? || last.finished_at.nil? || last.finished_at < started)

    :failed if last && last.state.in?(%w[failed held_back])
  end

  def checks
    return [ :done, nil ] if checks_enabled.positive?

    [ nil, (:all_off if CisRule.exists?) ]
  end

  # Installed is what the server can know of it: an installer that asks to join, or a host that has.
  def agent
    return [ :done, nil ] if hosts.positive? || awaiting.positive?

    [ nil, (:no_release unless release?) ]
  end

  # Never done here: with the first evaluated host the steps are over.
  def report
    return [ nil, (:approve if awaiting.positive?) ] if hosts.zero?

    reason = HostVulnerabilityEvaluation.where(host_id: host.id).pick(:reason)
    return [ nil, :not_evaluated ] unless reason == "no_advisory_data" || NOT_REPORTED.include?(reason)
    return [ nil, :silent ] if reason != "no_advisory_data" && host.first_seen_at && host.first_seen_at < now - REPORT_MAX && HostPackageSet.where(host_id: host.id).none?

    [ :going, (:no_advisories if advisories_missing.any?) ]
  end

  def second_factor = [ (:done if @operator.second_factor), nil ]
end
