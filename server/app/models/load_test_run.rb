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

  # No agents run, so nothing is measured.
  def offline? = arrival == "offline"

  # Every host comes at the same moment.
  def together? = arrival == "together"

  # They came, and the server does not yet answer all of them in time.
  def catching_up? = together? && caught_up_seconds.nil?

  # It ends for this reason; the first one counts.
  def stop!(reason, at: Time.current, figure: nil, by: nil)
    return if end_reason

    transaction do
      update!(state: "stopping", end_reason: reason, end_figure: figure, ended_at: at, stopped_by: by)
      Audit.record(actor: by || Audit::SYSTEM, action: Audit::Actions::LOAD_TEST_STOPPED, target: self, changes: { reason: })
    end
  end

  # A test must have measured this long with every host online before it says that they stayed online (ADR 0039: the design
  # holds its result as long).
  HOLD = 4.minutes
  BREAK = LoadTest::Limits::UNANSWERED_SECONDS.seconds # after so long without numbers those minutes start again

  # It runs now. A host comes online with its first heartbeat, so all are due within one interval, and a minute more.
  def begin!(heartbeat_seconds)
    self.running_at ||= Time.current
    self.online_due_at ||= running_at + heartbeat_seconds + 1.minute
  end

  # The last minute's numbers, and what they mean for the summary.
  def measured(report)
    figures = report.slice(:hosts_online, :requests_due, :requests_answered, :response_ms)
    return if figures.empty? || online_due_at.nil? || offline?

    # One that is missing was not measured in this minute, so the last one no longer counts.
    assign_attributes(requests_due: nil, requests_answered: nil, response_ms: nil, **figures)
    if report[:hosts_online]
      self.highest_online = [ highest_online.to_i, hosts_online ].max
      self.all_online_at ||= Time.current if hosts_online >= hosts
      self.lowest_online = [ lowest_online || hosts, hosts_online ].min if all_online_at
    end
    return unless report.key?(:behind)

    measured_now if all_online_at && report[:hosts_online]
    catch_up(report) if catching_up?
    judge(report) if !catching_up? && Time.current > (all_online_at ? all_online_at + 1.minute : online_due_at)
  end

  # Every host stayed online and its requests were answered in time, for long enough, until the test ended as asked.
  def kept_all? = as_asked? && lowest_online == hosts && !fell_behind && !own_limit && held?

  # What was seen of the server, for good: requests not answered in time, or hosts that did not come or stay online when
  # that was not the agents' doing.
  def not_kept_up?
    return false if catching_up? && !overdue?

    fell_behind || (!own_limit && (lowest_online ? lowest_online < hosts || catching_up? : late?))
  end

  # Not every host came online by the time that all should have been.
  def late? = all_online_at.nil? && overdue?

  def overdue? = online_due_at.present? && (ended_at || Time.current) > online_due_at

  # Whether a whole minute since every host was online has been measured.
  def judged? = !catching_up? && measured_at.present? && measured_at > all_online_at + 1.minute

  # Measured for long enough without a break, until the end.
  def held? = judged? && measured_at >= measured_since + HOLD && measured_at >= (ended_at || Time.current) - BREAK

  # Until the operator or the time limit ended it.
  def as_asked? = %w[operator time].include?(end_reason)

  def by_operator? = end_reason == "operator"

  # From the request to the end: what the operator waited.
  def lasted = (ended_at || Time.current) - created_at

  private

  # There were numbers now, with every host online at least once before.
  def measured_now
    self.measured_since = Time.current if measured_at.nil? || measured_at < BREAK.ago
    self.measured_at = Time.current
  end

  # It has caught up once every host is online and a whole minute's requests were answered in time. How long it took counts
  # from when the agents started to the last request that was late, or until every host was online if that was later.
  def catch_up(report)
    # Until then it is not for good. Within the time that it has for it, only whose doing it is in the last minute counts, and
    # after that the server's part stays.
    self.fell_behind = overdue? && (fell_behind || report[:behind])
    self.own_limit = report[:own_limit] && (overdue? || !report[:behind])
    self.gave_out = nil unless fell_behind
    self.gave_out ||= report[:busy] if fell_behind && report[:behind]
    return if report[:hosts_online].to_i < hosts || report[:behind] || report[:own_limit] || report[:agents_seconds] < 60

    self.fell_behind = false
    self.gave_out = nil
    started = Time.current - report[:agents_seconds]
    self.caught_up_seconds = [ (all_online_at - started).ceil, report[:late_seconds].to_i, 0 ].max
    self.measured_since = Time.current # the minutes that it must hold begin
  end

  # How the server copes counts once a whole minute was measured after every host was online, since hosts that just came
  # online cost more, or after all should have been.
  def judge(report)
    self.own_limit ||= report[:own_limit]
    self.gave_out ||= report[:busy] if report[:behind]
    self.fell_behind ||= report[:behind]
  end
end
