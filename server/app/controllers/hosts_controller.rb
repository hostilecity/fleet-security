# The fleet list and host detail pages (FR-1.5, P1-D02, P1-D03), pre-registration and editing (P1-D04).
# Revoke, retire, re-enroll, and requesting fresh reports (P2-S03) are in HostActionsController.
class HostsController < ApplicationController
  include ShowsEnrollmentToken
  include HostTab
  reads_from_replica only: %i[index] # a caught-up replica when one is configured (#198)

  FIELDS = %i[name hostname tags description notes].freeze
  HISTORY_LIMIT = 25
  STATUS_HISTORY_LIMIT = 20
  AUDIT_LIMIT = 20
  UPDATE_HISTORY_LIMIT = 20
  REPORT_REQUEST_LIMIT = 10

  def index
    @fleet = FleetList.new(params.permit(*FleetList::PARAMS))
    @layout = FleetLayout.of(current_operator)
    @hosts = @fleet.hosts
    @deadlines = FleetDeadlines.new(now: @fleet.now) if @fleet.deadline && @fleet.deadline_policy
    # "Likely terminated" (#343): the rows' flag, the count and its warning, from one cutoff; nil while the flag is off.
    @terminated_after = LikelyTerminated.after
    @terminated_cutoff = LikelyTerminated.cutoff(now: @fleet.now, after: @terminated_after)
    @counts = FleetList.view_counts(terminated_before: @terminated_cutoff, now: @fleet.now) # the views' tabs, and what the notes say
    @total = @fleet.total(@counts)
    @saved_views = current_operator.saved_views.on(FleetLayout::PAGE).to_a
    @current_view = @saved_views.find { |view| view.shown_by?(@fleet, asked: params[:view]) }
    @tags = FleetList.tags
    @awaiting_approval = OnboardingRequest.awaiting.count
    @compliance = FleetCompliance.rows_for(@hosts.select { |host| host.enrollment_state == "active" }) # only active hosts are tracked
    @rules_defined = CisRule.exists?
    # The Exposure and Work cells' honesty rules (VT-SCORES #262), read once a page.
    @advisory_freshness = Advisories::Freshness.statuses
    @scores = { sources: { signals: Signals::Freshness.statuses, trackers: DebianTriage::Freshness.statuses, advisories: @advisory_freshness },
                badges: Setting.vulnerability_badges, package_interval: ReportSchedule.intervals.fetch("packages") }
    @task_limit = TaskSettings.max_hosts_per_batch
  end

  def show
    load_host_tab # retired hosts keep their page and history
    @inventory = @host.inventory
    @history = history
    @status_events = @host.status_events.order(occurred_at: :desc, id: :desc).limit(STATUS_HISTORY_LIMIT)
    @audit_entries = AuditEntry.for_target(@host).order(occurred_at: :desc, id: :desc).limit(AUDIT_LIMIT).to_a
    @actors = audit_actors(@audit_entries)
    @report_requests = @host.report_requests.includes(:requested_by).order(requested_at: :desc, id: :desc).limit(REPORT_REQUEST_LIMIT)
    @availability = ReportRequests.availability(host: @host)
    load_update_history
    load_next_actions
  end

  # Pre-register a host for an unattended install (P1-D04, DEC-17): the host is created pending with a
  # one-time token, shown once on the response to this POST and never again.
  def new
    @host = Host.new
  end

  def create
    @host, token = Enrollment::RegisterHost.call(host_params, actor: current_operator)
    show_token(token, created: true)
  rescue ActiveRecord::RecordInvalid => e
    @host = e.record
    render :new, status: :unprocessable_content
  end

  def edit
    @host = editable_host
  end

  def update
    @host = editable_host
    @host.edit!(host_params, actor: current_operator)
    redirect_to host_path(@host), notice: "Changes saved."
  rescue ActiveRecord::RecordInvalid
    render :edit, status: :unprocessable_content
  end

  private

  def host_params = params.expect(host: FIELDS)

  def editable_host = Host.in_fleet.find(params[:id]) # retired hosts are kept as they were

  # The exploitation signals' freshness, read before the summary, so a re-check that commits in between never leaves an old count beside
  # "nothing waits" (HostVulnerabilitiesController, review of #352, N2). Only the host's own page shows it.
  def load_host_tab
    @signals = Signals::Freshness.statuses
    super
  end

  # Why the host has its tier and what changed (UX-HOST #543), for a host in any state, and Do next for an active one: nothing can be done from here on another.
  def load_next_actions
    @activity = HostActivity.new(@host, summary: @summary)
    scored = @summary.vulnerabilities_evaluated? && @summary.scores&.scored?
    active = @host.enrollment_state == "active"
    open = HostOpenFindings.new(@host.id, high: false, acting: false) if scored || active # read once for both, as on the Vulnerabilities tab
    @exposure = HostExposure.new(@host.id, open:) if scored
    return unless active

    @decisions = HostDecisions.new(@host.id)
    @actions = HostNextActions.new(@host, summary: @summary, decisions: @decisions, work: HostVulnerabilityWork.new(@host.id, decisions: @decisions, open:),
                                          profile: @summary.vulnerability_evaluation&.ecosystem, terminated: LikelyTerminated.host?(@host, cutoff: LikelyTerminated.cutoff), deadlines: HostFindingDeadlines.new(@host))
  end

  # Newest first, each with the changes from the snapshot before it.
  def history
    snapshots = @host.inventory_snapshots.order(received_at: :desc, id: :desc).limit(HISTORY_LIMIT + 1).to_a
    snapshots.first(HISTORY_LIMIT).each_with_index.map do |snapshot, i|
      previous = snapshots[i + 1]
      { snapshot:, first: previous.nil? && snapshots.size <= HISTORY_LIMIT, changes: previous ? InventoryDiff.between(previous.stable, snapshot.stable) : [] }
    end
  end

  # The host's part in each rollout, newest first, with the latest result it reported for each (P1-D09). Only rows in
  # a stage that has opened, the gate the Agents page and the offer use (Rollouts.offer_scope, #245): a host chosen for
  # a later stage, including by a prepare that was interrupted and never retried, is not part of the rollout until the
  # stage opens, and may never be. The rollout is joined on its primary key; the host's rows come from their host_id index.
  def load_update_history
    @update_history = @host.rollout_hosts.joins(:rollout).where("rollout_hosts.stage <= rollouts.current_stage")
                           .includes(rollout: :agent_release).order(created_at: :desc, id: :desc).limit(UPDATE_HISTORY_LIMIT).to_a
    @update_results = @host.agent_updates.where(rollout_id: @update_history.map(&:rollout_id)).order(:received_at, :id).index_by(&:rollout_id)
  end

  # Display names for audit actors, loaded in two queries (three when a service credential acted).
  def audit_actors(entries)
    operators = Operator.where(id: entries.select { |e| e.actor_type == "operator" }.map(&:actor_id)).index_by(&:id)
    hosts = Host.where(id: entries.select { |e| e.actor_type == "host" }.map(&:actor_id)).index_by(&:id)
    credential_ids = entries.select { |e| e.actor_type == "service_credential" }.map(&:actor_id)
    credentials = credential_ids.any? ? ServiceCredential.where(id: credential_ids).index_by(&:id) : {}
    entries.to_h do |e|
      name = case e.actor_type
      when "operator" then operators[e.actor_id]&.display_name || "A former operator"
      when "host" then hosts[e.actor_id] ? "the host" : "a host"
      when "service_credential" then credentials[e.actor_id] ? "service credential #{credentials[e.actor_id].name}" : "a service credential"
      else "the system"
      end
      [ e.id, name ]
    end
  end
end
