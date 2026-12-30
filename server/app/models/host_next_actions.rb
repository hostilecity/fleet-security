# "Do next" on a host's page (UX-HOST #543, FR-6.2): what an operator can do about this host, in the overview's own order
# (NextActionOrder). Before it comes the agent's own trouble, which can make everything else on the page old or impossible: a credential used
# from another machine, recovery mode, a restart loop, or a host that is offline. Each has its notice on the page, or says what to do itself.
#
# A host not heard from is offered nothing that it cannot do while it is silent. A likely terminated one has only that and retiring it (approved mockup host-silent.html).
#
# What an action says is what it does. The update covers every package of the host and is offered only when the host takes the task now
# (Host#task_exclusion_reason; on by default, off where the VM's own configuration or an older agent's default says so) and none is under way. Packages that belong to one
# kernel are not among its fixes, since no update replaces them. Reboots and new kernels are done on the host: no task does them (DEC-14,
# DEC-16). None says that it clears findings: an update can be held back.
#
# With no action, the page says what is still open or not known (HostNextHelper#host_still_open), and "Nothing to do" only when neither is.
# Four statements beside the summary's and the work's: an open update task, the last one that held packages back, the finding that names the kernel, and its evidence.
class HostNextActions
  UPDATE = "apply_package_updates".freeze
  RULES = { update: %w[F1 F2], reboot: %w[K1], new_kernel: %w[K2] }.freeze

  # kind: identity, recovery or restart_loop (the agent's trouble), offline, update, reboot, new_kernel, overdue, decide, silent, verify (silent for so long that it may be gone) or retire. known_exploited: the
  # flaws it is for (HostSummary::KnownExploited). blocked: why the host cannot take the update. task: the one under way. away: "stale" or
  # "offline" when it is not heard from now. held_back: the last update, when it held packages back (its task).
  Action = Data.define(:kind, :known_exploited, :findings, :count, :blocked, :task, :kernel, :partly, :away, :held_back) do
    def initialize(kind:, known_exploited: [], findings: 0, count: 0, blocked: nil, task: nil, kernel: nil, partly: false, away: nil, held_back: nil) = super
    def known_exploited? = known_exploited.any?
  end

  attr_reader :work, :decisions

  # work: its HostVulnerabilityWork, with decisions, its HostDecisions. terminated: whether it is likely terminated. deadlines: its HostFindingDeadlines, where the overdue ones are said.
  def initialize(host, summary:, work:, decisions:, profile:, terminated: false, deadlines: nil)
    @host = host
    @summary = summary
    @work = work
    @decisions = decisions
    @table = profile && VulnerabilityTriage::Applicability.for(profile)
    @terminated = terminated
    @deadlines = deadlines
  end

  def to_a
    @to_a ||= if @terminated then [ Action.new(kind: :verify), Action.new(kind: :retire) ]
    else
      [ *trouble, *NextActionOrder.sort([ overdue, *known ].compact, &:known_exploited?) ]
    end
  end

  def any? = to_a.any?

  # Whether what is known of the host's findings is current enough to act on: evaluated, and triaged at least in part.
  def known? = @summary.vulnerabilities_evaluated? && @summary.scores&.scored?

  def untriaged = @summary.open_by_bucket[nil].to_i

  # Whether findings in Needs attention have a fix that this host cannot install without Ubuntu Pro.
  def pro_only? = @summary.pro_fix_count.positive?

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

  def trouble
    away = if @summary.silent? then :silent
    elsif @host.liveness_status == "offline" then :offline
    end
    [ (:identity if @host.machine_id_mismatch?), away, (:recovery if @host.recovering?), (:restart_loop if @host.restart_loop?) ].compact.map { |kind| Action.new(kind:) }
  end

  # Never from findings kept from an earlier evaluation: those are not re-checked.
  def known
    return [] unless known?

    changes = [ update, new_kernel ].compact.sort_by.with_index { |action, i| [ -action.findings, i ] }
    [ reboot, *changes, decide ].compact
  end

  # Said on old data too: it could only have got worse.
  def overdue = (Action.new(kind: :overdue, count: @deadlines.overdue) if @deadlines&.on? && @deadlines.overdue.positive?)

  def find_update
    upgrades = @work.upgrades.reject { |upgrade| versioned(upgrade).size == upgrade.packages.size }
    return if upgrades.empty?

    exploited = exploited_by(:update) - exploited_versioned
    under_way = open_update
    Action.new(kind: :update, known_exploited: exploited, findings: upgrades.sum(&:findings), count: upgrades.size, blocked:, task: under_way, held_back: (last_held_back unless under_way), away: @host.liveness_status.presence_in(%w[stale offline]),
               partly: upgrades.any? { |upgrade| versioned(upgrade).any? })
  end

  # Why the host cannot take the update now, or nil: silent, its agent in recovery mode, which runs no task, or TaskBatches' own reasons.
  def blocked
    return "silent" if @summary.silent?
    return "recovering" if @host.recovering?

    @host.task_exclusion_reason(TaskCatalog.current.entry(UPDATE))
  end

  def open_update = @host.tasks.open_now.where(task_type: UPDATE).order(:id).first

  # The newest update that has a result, when it held packages back: the same update would hold them back again.
  def last_held_back
    task = @host.tasks.where(task_type: UPDATE).where("tasks.result_details ? 'packages_held_back'").order(id: :desc).first
    task if task && task.result_details["packages_held_back"].any?
  end

  def reboot
    return unless @work.reboot || @work.reboot_flag_only?

    Action.new(kind: :reboot, known_exploited: exploited_by(:reboot), findings: @work.reboot&.findings.to_i, kernel: (kernel if @work.reboot))
  end

  # Also where only a new kernel's packages fix something: a known exploited flaw, or all that is left.
  def new_kernel
    return unless @work.kernel_install || exploited_versioned.any? || (versioned? && @work.upgrades.all? { |upgrade| versioned(upgrade).size == upgrade.packages.size })

    findings = if @work.kernel_install then @work.kernel_install.findings + exploited_versioned.uniq { |row| [ row.advisory_id, row.package ] }.size
    elsif update.nil? then @work.upgrade_findings
    else 0 # not counted apart from the update's
    end
    Action.new(kind: :new_kernel, known_exploited: exploited_by(:new_kernel) + exploited_versioned, findings:)
  end

  # Decisions due, on what has no fix or on a decision that ended or is about to.
  def decide
    return unless @work.decisions_due.positive?

    exploited = @summary.known_exploited.select { |row| @work.due_ids.include?(row.advisory_id) }
    Action.new(kind: :decide, known_exploited: exploited, count: @work.decisions_due)
  end

  def exploited_versioned = exploited_by(:update).select { |row| @table&.versioned_abi(row.package, row.source) }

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
