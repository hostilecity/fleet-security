# The set-up steps in the overview's place on a new server (UX-FIRSTRUN #545, FR-6.3; approved mockup docs/mockups/enterprise/first-run.html):
# advisory data, the starter checks, the first agent, its first report, and the operator's own second factor.
#
# Each step's state is what the server has, never what was pressed, so it is the same for everyone who signs in, but for the second
# factor, which is each operator's own. A step is
# - done: what it is for is there;
# - going: it runs by itself now (an import, an agent's first report), and nothing is to be done but wait;
# - now: the first of the others; or later.
#
# With the first host evaluated they are over for everyone, for good: a fleet that is no longer evaluated, or whose hosts were all retired,
# is not a new server, and its overview says what is wrong. What is then left of LEFT, a second factor and a backup, is a section of the
# overview until it is there (approved mockup first-run-left.html). An operator can put all of it away at any time.
#
# A server from before these steps never shows any of it (the setting set_up.existing_server; owner decision 2026-12-29), nor does the
# overview ask it more than that, from the copy each process keeps for seconds. For an operator who put them away, for asks the database nothing.
class FirstRun
  KEYS = %i[advisories checks agent report second_factor backup].freeze
  LEFT = %i[second_factor backup].freeze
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
    # What this operator is to be shown, or nil. left? says which: every step in the overview's place, or what is left as a part of it.
    def for(operator, overview:)
      return if operator.set_up_dismissed_at || existing_server?

      first_run = new(operator, overview:, left: overview.totals.evaluated.positive? || over?)
      first_run unless first_run.left? && (overview.hosts.zero? || first_run.steps.empty?)
    end

    def existing_server? = SettingsCache.fetch("set_up.existing_server") { Setting.get("set_up.existing_server") }

    # Something the steps show has changed: open pages show it. Nothing on a server that is past them, whose pages have their own refreshes.
    def changed! = (FleetBroadcast.refresh unless existing_server? || over?)

    # Whether a host was ever evaluated here: now, before it stopped being (its findings are then kept), or on a day that was counted.
    def over?
      HostVulnerabilityEvaluation.where(state: "evaluated").or(HostVulnerabilityEvaluation.where.not(kept_from_at: nil)).exists? ||
        VulnerabilityDailyTotal.where("hosts_evaluated > 0").exists?
    end
  end

  attr_reader :overview, :now

  def initialize(operator, overview:, left: false)
    @operator = operator
    @left = left
    @overview = overview
    @now = overview.now
  end

  def left? = @left

  # Of what is left, only that.
  def steps
    @steps ||= begin
      found = (left? ? LEFT : KEYS).map { |key| Step.new(key, *send(key)) }
      found = found.reject(&:done?) if left?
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
  def checks_by_profile = @checks_by_profile ||= Ecosystems.supported.index_with(0).merge(profiles_of(CisRule.enabled).tally)

  def hosts = overview.hosts
  # The host that the words are about: the newest, since a second machine is what one tries when the first does not come through.
  def host = @host ||= Host.active.order(id: :desc).first
  def awaiting = @awaiting ||= OnboardingRequest.awaiting(now).count
  # Whether an installer was approved and has not collected its credential yet, which it does within seconds.
  def joining? = OnboardingRequest.where(state: "approved").where("expires_at > ?", now).exists?
  def release? = AgentRelease.current.present? # as the install page asks

  private

  # The profile of each rule for each distribution it is for, so once for every rule and profile.
  def profiles_of(rules)
    applies = rules.joins(:current_version).pluck("cis_rule_versions.applies_to")
    Ecosystems::TABLE.flat_map { |(id, version), profile| [ profile ] * applies.count { |platforms| CisRules::Evaluator.applies?(platforms, { "id" => id, "version_id" => version }) } }
  end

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

  # Done when a check is on for every distribution. why: some are there and only turned off, or some are missing.
  def checks
    off = checks_by_profile.select { |_, count| count.zero? }.keys
    return [ :done, nil ] if off.empty?
    return [ nil, nil ] if CisRule.none?

    [ nil, (off - profiles_of(CisRule.all)).any? ? :some : :off ]
  end

  # Installed is what the server can know of it: an installer that asks to join, one that was let in and is about to, or a host that has.
  def agent
    return [ :done, nil ] if hosts.positive? || awaiting.positive? || joining?

    [ nil, (:no_release unless release?) ]
  end

  # Never done here: with the first evaluated host the steps are over. It is under way for REPORT_MAX at most, from what was last to come:
  # the host, its packages or the data they are compared with. After that it says what is missing.
  def report
    return (if awaiting.positive? then [ nil, :approve ] elsif joining? then [ :going, :joining ] else [ nil, nil ] end) if hosts.zero?

    reason, ecosystem = HostVulnerabilityEvaluation.where(host_id: host.id).pick(:reason, :ecosystem)
    if reason == "no_advisory_data" then without_data(ecosystem)
    elsif NOT_REPORTED.exclude?(reason) then [ nil, :not_evaluated ]
    elsif (reported = HostPackageSet.where(host_id: host.id).maximum(:received_at)) then waiting(since: reported, late: :not_checked)
    else waiting(since: joined_at, late: host.last_seen_at ? :no_packages : :no_contact)
    end
  end

  def waiting(since:, late:) = since > now - REPORT_MAX ? [ :going, nil ] : [ nil, late ]
  # Its credential's: first_seen_at is not known before the first contact.
  def joined_at = host.agent_credentials.maximum(:created_at) || host.created_at

  # Its distribution's advisories are not in: they come with the first step, or this server does not get them.
  def without_data(ecosystem)
    status = Advisories::Freshness.for_profile(freshness, ecosystem)
    return waiting(since: status.updated_at, late: :not_checked) if status && !status.never?
    return [ nil, :no_data ] unless status && feed_on?(status)

    [ (:going if import_state(status) == :going), :no_advisories ]
  end

  def second_factor = [ (:done if @operator.second_factor), nil ]
  # Whether one was ever completed. That it is recent is for /health to say.
  def backup = [ (:done if Backup::Status.last_success_at), nil ]
end
