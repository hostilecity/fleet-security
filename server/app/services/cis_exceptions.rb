# Exceptions to CIS-aligned rules (CIS-EXCEPTIONS #550, FR-6.6, FR-S.3, ADR 0044): every way one is written. CisException is the
# row, cis_excepted_failures (SQL) says what one covers, and CisExceptions::Recount keeps the counts.
#
# actor: the operator, or Audit::SYSTEM for the command line on the server. Each call is one transaction with its audit entry,
# on the rule, and locks the rule, then the exception, then the operator. The rule's lock keeps an edit that raises its
# severity (CisRule#revise!), and another request for the same place, from passing a new exception: the edit suspends it, or it is made for the new severity.
# - record!: a rule on one host or tag, one current exception for each. At most FLEET_CIS_EXCEPTION_MAX_DAYS (365) days.
# - change!: another reason or last day, within the limit counted from the day it was made, so none goes on for ever.
# - replace!: ends it and makes a new one in its place, for the rule's severity now, with the limit counted from today. How a
#   suspended one is accepted again, and how one is extended past its limit.
# - end!: ended by the operator.
# - Lifecycle: what ends or suspends one without an operator.
#
# More than STEP_UP_ABOVE made by one operator within STEP_UP_WINDOW, in any session, need the second factor, as finding
# decisions do. The caller asks for the code (step_up_needed?), and the count is checked again under the operator's lock.
module CisExceptions
  STEP_UP_ABOVE = 10
  STEP_UP_WINDOW = 15.minutes
  # Days before its last one from which an exception is due.
  EXPIRING_WITHIN = 7
  REASON_LENGTH = 10..1000

  # What a call did: the exception written, or the problems ({ field => sentence }).
  Outcome = Data.define(:exception, :errors) do
    def saved? = errors.empty?
  end

  class Refused < StandardError
    attr_reader :field

    def initialize(field, message)
      @field = field
      super(message)
    end
  end

  module_function

  def max_days = Rails.configuration.x.cis_exceptions.max_days

  # Exceptions the operator made within STEP_UP_WINDOW, in any session, new ones that replaced another included.
  def recent_count(operator, now: Time.current) = CisException.where(created_by_id: operator.id, created_at: (now - STEP_UP_WINDOW)..).count

  def step_up_needed?(actor, now: Time.current) = actor.is_a?(Operator) && recent_count(actor, now:) + 1 > STEP_UP_ABOVE

  # The hosts in the fleet on which the rule fails now: all, or among the host or the tag's, which an exception there would cover.
  def failing_hosts(rule, host_id: nil, tag: nil)
    hosts = Host.in_fleet.where(id: CisResult.where(cis_rule_id: rule.id, result: "fail").select(:host_id))
    return hosts.tagged(tag) if tag

    host_id ? hosts.where(id: host_id) : hosts
  end

  # { rule id => [exceptions] }: those that cover a failure on the host now, the one that lasts longest first.
  def covering(host_id)
    ids = CisException.connection.select_values(CisException.sanitize_sql_array([ "SELECT cis_exception_id FROM cis_excepted_failures(ARRAY[?]::bigint[])", host_id ]))
    ids.empty? ? {} : CisException.where(id: ids).order(expires_on: :desc, id: :asc).group_by(&:cis_rule_id)
  end

  # params: host_id or tag, reason, and expires_on ("YYYY-MM-DD", the last day it applies, UTC).
  # stepped_up: whether this request passed the second factor.
  def record!(rule:, actor:, params:, stepped_up: false, now: Time.current)
    write(rule.id, params, from: now.to_date, today: now.to_date) do |locked_rule, reason, expires_on|
      host_id, tag = target!(params)
      existing = CisException.current.lock.find_by(cis_rule_id: locked_rule.id, host_id:, tag:)
      raise Refused.new(:target, "This check already has an exception there. Change, replace or end that one.") if existing && !existing.lapsed?(now.to_date)

      Lifecycle.finish!(existing, "expired", now:) if existing

      create!(locked_rule, host_id:, tag:, reason:, expires_on:, actor:, stepped_up:, now:)
    end
  end

  def change!(exception, actor:, params:, now: Time.current)
    today = now.to_date
    write(exception.cis_rule_id, params, from: exception.created_at.to_date, today:, keep: exception.expires_on) do |_, reason, expires_on|
      current = lock_current!(exception)
      next lapsed!(current, now) if current.lapsed?(today)
      raise Refused.new(:base, "It is suspended: the check's severity rose. Replace it to accept the new severity, or end it.") if current.suspended?

      changes = { "reason" => [ current.reason, reason ], "until" => [ current.expires_on.iso8601, expires_on.iso8601 ] }.reject { |_, (before, after)| before == after }
      raise Refused.new(:base, "Nothing changed: edit the reason or the date.") if changes.empty?

      current.update!(reason:, expires_on:)
      audit(current, Audit::Actions::RULE_EXCEPTION_CHANGED, actor:, changes:)
      current
    end
  end

  def replace!(exception, actor:, params:, stepped_up: false, now: Time.current)
    write(exception.cis_rule_id, params, from: now.to_date, today: now.to_date) do |rule, reason, expires_on|
      current = lock_current!(exception)
      in_fleet!(current.host_id) if current.host_id
      if current.lapsed?(now.to_date) then Lifecycle.finish!(current, "expired", now:)
      else finish_by!(current, "replaced", actor:, now:)
      end
      create!(rule, host_id: current.host_id, tag: current.tag, reason:, expires_on:, actor:, stepped_up:, now:)
    end
  end

  # What the form does: change! where that can give the last day asked for, and replace! where it cannot, because the exception is
  # suspended or the day is past its limit. The last day it has is never past it, though the limit was lowered since (change!),
  # so correcting the reason does not renew. renews? says which, for the form's words and the second factor.
  def save!(exception, actor:, params:, stepped_up: false, now: Time.current)
    return replace!(exception, actor:, params:, stepped_up:, now:) if renews?(exception, params[:expires_on])

    change!(exception, actor:, params:, now:)
  end

  def renews?(exception, expires_on)
    exception.suspended? || (expires_on.to_s != exception.expires_on.iso8601 && expires_on.to_s > (exception.created_at.to_date + max_days).iso8601)
  end

  def end!(exception, actor:, now: Time.current)
    guarded do
      CisException.transaction do
        current = lock_current!(exception)
        next lapsed!(current, now) if current.lapsed?(now.to_date)

        finish_by!(current, "operator", actor:, now:)
        Recount.later
        current
      end
    end
  end

  # What every audit entry of an exception names besides its rule, the entry's target.
  def identity(exception) = { "exception_id" => exception.id, "host_id" => exception.host_id, "tag" => exception.tag }.compact

  def audit(exception, action, actor:, changes:, **)
    Audit.record(actor:, action:, target: exception.cis_rule, changes: identity(exception).merge(changes), **)
  end

  # Runs the block under the rule's lock with the reason and last day checked, and gives its exception's Outcome.
  # NO KEY UPDATE: an evaluation can still write results that name the rule.
  # keep: the last day it has, which stays allowed though the limit was lowered since.
  def write(rule_id, params, from:, today:, keep: nil)
    reason = FindingDecision.sanitize_reason(params[:reason])
    expires_on, problem = expiry(params[:expires_on], from:, today:, keep:)
    errors = { reason: reason_problem(reason), expires_on: problem }.compact
    return Outcome.new(exception: nil, errors:) if errors.any?

    guarded do
      CisException.transaction do
        rule = CisRule.lock("FOR NO KEY UPDATE").find(rule_id)
        yield(rule, reason, expires_on).tap { Recount.later }
      end
    end
  end

  # The block's exception, or its refusal. :lapsed: it had passed its last day, and that is now saved.
  def guarded
    result = yield
    return Outcome.new(exception: nil, errors: { base: "It passed its last day, so it has ended. Record a new one to go on." }) if result == :lapsed

    Outcome.new(exception: result, errors: {})
  rescue Refused => e
    Outcome.new(exception: nil, errors: { e.field => e.message })
  end

  def create!(rule, host_id:, tag:, reason:, expires_on:, actor:, stepped_up:, now:)
    operator = actor if actor.is_a?(Operator)
    if operator
      # Two requests at once are counted one after the other. NO KEY: each may already hold the operator's row for the
      # foreign key of the exception it ended (replace!), and FOR UPDATE would then wait for the other's (review of #601).
      Operator.lock("FOR NO KEY UPDATE").where(id: operator.id).pluck(:id)
      if step_up_needed?(operator, now:) && !stepped_up
        raise Refused.new(:second_factor_code, "You have made #{recent_count(operator, now:)} exceptions in the last #{STEP_UP_WINDOW.in_minutes.to_i} minutes, in any session; " \
                                               "more than #{STEP_UP_ABOVE} need a code from your authenticator app. Nothing was saved.")
      end
    end
    exception = CisException.create!(cis_rule: rule, host_id:, tag:, reason:, expires_on:, severity: rule.current_version.severity, created_by: operator,
                                     request_id: Current.request_id, created_at: now)
    audit(exception, Audit::Actions::RULE_EXCEPTION_RECORDED, actor:, changes: { "severity" => exception.severity, "reason" => reason, "until" => expires_on.iso8601 })
    exception
  end

  # [host id, nil] or [nil, tag].
  def target!(params)
    host_id, tag = params[:host_id].presence, params[:tag].presence
    raise Refused.new(:target, "Choose one host or one tag.") unless host_id.nil? ^ tag.nil?
    return [ in_fleet!(host_id), nil ] if host_id

    tag = Host.normalize_tag(tag)
    raise Refused.new(:target, "A tag is 1 to 32 lowercase letters, digits, - or _.") unless tag.match?(Host::TAG_FORMAT)

    [ nil, tag ]
  end

  def in_fleet!(host_id)
    id = host_id.to_s.match?(/\A[1-9]\d{0,17}\z/) ? host_id.to_i : nil
    raise Refused.new(:target, "No host in the fleet has this id.") unless id && Host.in_fleet.exists?(id)

    id
  end

  def lock_current!(exception)
    current = CisException.lock.find(exception.id)
    raise Refused.new(:base, "This exception has already ended (#{CisException::ENDINGS.fetch(current.ended_why)}).") unless current.current?

    current
  end

  def lapsed!(exception, now)
    Lifecycle.finish!(exception, "expired", now:)
    :lapsed
  end

  def finish_by!(exception, why, actor:, now:)
    exception.update!(ended_at: now, ended_why: why, ended_by: (actor if actor.is_a?(Operator)))
    audit(exception, Audit::Actions::RULE_EXCEPTION_ENDED, actor:, changes: { "ended_why" => CisException::ENDINGS.fetch(why), "until" => exception.expires_on.iso8601 })
  end

  def reason_problem(reason)
    return if REASON_LENGTH.cover?(reason.length)

    reason.length < REASON_LENGTH.min ? "Say why this check does not fit here, in at least #{REASON_LENGTH.min} characters." : "Keep the reason to #{REASON_LENGTH.max} characters (this is #{reason.length})."
  end

  # [date, problem].
  def expiry(text, from:, today:, keep:)
    date = text.to_s.match?(/\A\d{4}-\d{2}-\d{2}\z/) ? Date.iso8601(text.to_s) : nil
    last = from + max_days
    return [ nil, "Give the last day it applies, as a date (YYYY-MM-DD)." ] unless date
    return [ date, nil ] if date == keep
    return [ nil, "Pick today or a later date." ] if date < today
    return [ nil, "Pick a date up to #{long_date(last)}, #{limit_words} from #{from == today ? 'today' : "#{long_date(from)}, when it was made"}." ] if date > last

    [ date, nil ]
  rescue Date::Error
    [ nil, "Give the last day it applies, as a date (YYYY-MM-DD)." ]
  end

  def long_date(date) = date.strftime("%-d %B %Y")

  def limit_words = max_days == 365 ? "one year" : "#{max_days} #{'day'.pluralize(max_days)}"

  private_class_method :long_date, :limit_words, :write, :guarded, :create!, :target!, :in_fleet!, :lock_current!, :lapsed!, :finish_by!, :reason_problem, :expiry
end
