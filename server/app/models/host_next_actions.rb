# "Do next" on a host's page (UX-HOST #543, FR-6.2): what an operator can do about this host, by the overview's published order
# (FleetNextActions, #541), for one host:
#
# 1. What fixes a known exploited flaw, then a known exploited flaw that needs a decision. 2. The reboot that finishes an update. 3. The
# package update or the new kernel, the one with more fixes first. 4. Decisions due on what has no fix.
#
# A host not heard from for over a day has other work first: find out whether it still runs. Its other actions follow, but none that a
# silent host cannot do. A likely terminated one has only that and retiring it (approved mockup host-silent.html).
#
# What an action says is what it does. The update covers every package of the host and is offered only when the host takes the task now
# (Host#task_exclusion_reason; off on every VM until its own configuration enables it) and none is under way. Packages that belong to one
# kernel are not among its fixes, since no update replaces them. Reboots and new kernels are done on the host: no task does them (DEC-14,
# DEC-16). None says that it clears findings: an update can be held back.
#
# With no action, the page says what is still open or not known (HostNextHelper#host_still_open), and "Nothing to do" only when neither is.
# Three statements beside the summary's and the work's: an open update task, the finding that names the kernel, and its evidence.
class HostNextActions
  UPDATE = "apply_package_updates".freeze
  RULES = { update: %w[F1 F2], reboot: %w[K1], new_kernel: %w[K2] }.freeze

  # kind: update, reboot, new_kernel, decide, silent, verify (silent for so long that it may be gone) or retire. known_exploited: the
  # flaws it is for (HostSummary::KnownExploited). blocked: why the host cannot take the update. task: the one under way. away: "stale" or
  # "offline" when it is not heard from now.
  Action = Data.define(:kind, :known_exploited, :findings, :count, :blocked, :task, :kernel, :partly, :away) do
    def initialize(kind:, known_exploited: [], findings: 0, count: 0, blocked: nil, task: nil, kernel: nil, partly: false, away: nil) = super
    def known_exploited? = known_exploited.any?
  end

  attr_reader :work, :decisions

  # work: its HostVulnerabilityWork, with decisions, its HostDecisions. terminated: whether it is likely terminated.
  def initialize(host, summary:, work:, decisions:, profile:, terminated: false)
    @host = host
    @summary = summary
    @work = work
    @decisions = decisions
    @table = profile && VulnerabilityTriage::Applicability.for(profile)
    @terminated = terminated
  end

  def to_a
    @to_a ||= if @terminated then [ Action.new(kind: :verify), Action.new(kind: :retire) ]
    else
      ranked = known.sort_by.with_index { |action, i| [ action.known_exploited? ? 0 : 1, action.known_exploited? && action.kind == :decide ? 1 : 0, i ] }
      [ (Action.new(kind: :silent) if @summary.silent?), *ranked ].compact
    end
  end

  def any? = to_a.any?

  # Whether what is known of the host's findings is current enough to act on: evaluated, and triaged at least in part.
  def known? = @summary.vulnerabilities_evaluated? && @summary.scores&.scored?

  def untriaged = @summary.open_by_bucket[nil].to_i

  # Until when the risk is accepted on the accepted advisories in Needs attention: the first day one of them ends.
  def accepted_until
    (@decisions.accepted_ids & @work.attention_ids - @work.due_ids).filter_map { |id| @decisions.for(id)&.expires_on }.min
  end

  # Whether packages that only a new kernel replaces are among those with a fix.
  def versioned? = @work.upgrades.any? { |upgrade| versioned(upgrade).any? }

  # The package update, or nil with none to suggest: also for the Vulnerabilities tab's button.
  def update
    return @update if defined?(@update)

    @update = (find_update if known?)
  end

  private

  # Never from findings kept from an earlier evaluation: those are not re-checked.
  def known
    return [] unless known?

    changes = [ update, new_kernel ].compact.sort_by.with_index { |action, i| [ -action.findings, i ] }
    [ reboot, *changes, decide ].compact
  end

  def find_update
    upgrades = @work.upgrades.reject { |upgrade| versioned(upgrade).size == upgrade.packages.size }
    return if upgrades.empty?

    exploited = exploited_by(:update).reject { |row| @table&.versioned_abi(row.package, row.source) }
    Action.new(kind: :update, known_exploited: exploited, findings: upgrades.sum(&:findings), count: upgrades.size, blocked:, task: open_update, away: @host.liveness_status.presence_in(%w[stale offline]),
               partly: upgrades.any? { |upgrade| versioned(upgrade).any? })
  end

  # Why the host cannot take the update now, or nil: silent, its agent in recovery mode, which runs no task, or TaskBatches' own reasons.
  def blocked
    return "silent" if @summary.silent?
    return "recovering" if @host.recovering?

    @host.task_exclusion_reason(TaskCatalog.current.entry(UPDATE))
  end

  def open_update = @host.tasks.open_now.where(task_type: UPDATE).order(:id).first

  def reboot
    return unless @work.reboot || @work.reboot_flag_only?

    Action.new(kind: :reboot, known_exploited: exploited_by(:reboot), findings: @work.reboot&.findings.to_i, kernel: (kernel if @work.reboot))
  end

  def new_kernel
    return unless @work.kernel_install || (versioned? && @work.upgrades.all? { |upgrade| versioned(upgrade).size == upgrade.packages.size })

    Action.new(kind: :new_kernel, known_exploited: exploited_by(:new_kernel), findings: @work.kernel_install ? @work.kernel_install.findings : @work.upgrade_findings)
  end

  # Decisions due, on what has no fix or on a decision that ended or is about to.
  def decide
    return unless @work.decisions_due.positive?

    exploited = @summary.known_exploited.select { |row| @work.due_ids.include?(row.advisory_id) }
    Action.new(kind: :decide, known_exploited: exploited, count: @work.decisions_due)
  end

  def exploited_by(kind) = @summary.known_exploited.select { |row| RULES.fetch(kind).include?(row.rule) }

  def versioned(upgrade) = @table ? upgrade.packages.select { |package| @table.versioned_abi(package, upgrade.source) } : []

  # The release a reboot goes into, while today's data still says so (as HostVulnerabilitiesHelper#kernel_action): nil once it may be
  # running already or gone.
  def kernel
    finding = VulnerabilityFinding.active.where(host_id: @host.id, bucket_rule: VulnerabilityTriage::RULE_IDS.fetch("K1")).order(:id).first
    inputs = finding && VulnerabilityTriage::Explain.load([ finding ])[finding.id]
    inputs if inputs && VulnerabilityTriage.classify(inputs).rule == "K1"
  end
end
