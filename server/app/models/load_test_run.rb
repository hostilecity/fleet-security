# A load test (FR-S.8, ADR 0039): its settings, who started and stopped it, and how it ended. The index allows one unfinished.
#
# requested: the container has not said yet that it runs it. setting_up, running: as the container says. stopping: it has a
# reason to end, and the container has not started afresh yet. finished: nothing of it is left but this row.
class LoadTestRun < ApplicationRecord
  belongs_to :started_by, class_name: "Operator"
  belongs_to :stopped_by, class_name: "Operator", optional: true

  scope :unfinished, -> { where.not(state: "finished") }
  scope :newest_first, -> { order(id: :desc) }

  def finished? = state == "finished"

  def stopping? = state == "stopping"

  # It ends for this reason; the first one counts.
  def stop!(reason, at: Time.current, figure: nil, by: nil)
    return if end_reason

    transaction do
      update!(state: "stopping", end_reason: reason, end_figure: figure, ended_at: at, stopped_by: by)
      Audit.record(actor: by || Audit::SYSTEM, action: Audit::Actions::LOAD_TEST_STOPPED, target: self, changes: { reason: })
    end
  end

  # The last minute's numbers, and what they mean for the summary. How the server copes counts from a minute after every host
  # was online, since hosts that just came online cost more.
  def measured(report)
    assign_attributes(report.slice(:hosts_online, :requests_due, :requests_answered, :response_ms))
    return unless hosts_online

    self.all_online_at ||= Time.current if hosts_online >= hosts
    self.lowest_online = [ lowest_online || hosts, hosts_online ].min if all_online_at
    return unless all_online_at&.before?(1.minute.ago)

    self.own_limit ||= report[:own_limit]
    self.fell_behind ||= report[:behind]
  end

  # Every host stayed online, and its requests were answered in time.
  def kept_all? = lowest_online == hosts && !fell_behind && !own_limit

  def by_operator? = end_reason == "operator"

  # From the request to the end: what the operator waited.
  def lasted = (ended_at || Time.current) - created_at
end
