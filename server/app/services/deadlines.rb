# Remediation deadlines (SLA-POLICY #551, FR-6.8, ADR 0051): how long a finding with a fix may stay open, by a policy the
# operator sets. There is none until then, and nothing here has a default for it.
#
# The rules, each with its spec (spec/services/deadlines/sync_spec.rb):
# - Which findings: those in Fix available. No fix, or one the host does not need (a kernel that is not running), no deadline.
# - It counts from when the finding entered Fix available (vulnerability_findings.fix_since), so nobody is late for a fix
#   that did not exist. Nothing pauses it. A decision cannot: none can be made on a finding with a fix, and one made before
#   ends when the fix appears, which is when the time starts.
# - Due: that time plus the days its severity, CISA's list and the host's tags give now. So a new severity, listing, tag or
#   policy moves the day of an open deadline, always counted from the same start.
# - It ends when the finding resolves, leaves Fix available, or has no days any more. Met only if it was fixed or removed by
#   the day it was due and everything that says so is known. A finding that returns gets a new one.
# - One that ended is never changed. An open one that was overdue keeps since when, whatever comes after.
# - Not known is never on time: Deadlines::State.
# CISA's own due dates (KevEntry) are CISA's and take no part.
#
# Triggers note the hosts a change can move in deadline_queue, and DeadlineJob works them out again (Sync), usually within
# a minute or two. Without a policy the triggers read one row.
module Deadlines
  # A problem with the policy given, in words for whoever typed it.
  class Invalid < StandardError; end
  # The policy is not the one that was to be replaced: somebody changed it since.
  class Changed < StandardError; end
  ANY = Object.new.freeze

  # One batch or change of the policy at a time (ADR 0031 lists the locks).
  LOCK_KEY = [ 551, 1 ].freeze
  LOCK = "SELECT pg_advisory_xact_lock(#{LOCK_KEY.join(', ')})".freeze
  # Hosts worked out in one transaction. It locks no row that a report or a page waits for.
  BATCH = 100
  # Rows of the queue read at once: a host can be in it many times.
  QUEUE_ROWS = 5_000
  ENQUEUE_FLEET = "INSERT INTO deadline_queue (host_id) SELECT id FROM hosts WHERE enrollment_state <> 'retired' ORDER BY id".freeze

  module_function

  # Puts a policy in force, audited. days: { "critical" => 15 }; tag_days: { "prod" => { "critical" => 7 } }. Every host is
  # worked out again in the background; until then its deadlines are not known. Returns it, or nil when it is the one in force.
  # replacing: the id of the newest policy as whoever changes it saw it, nil for none; raises Changed when there is another by now.
  def set_policy!(days:, actor:, tag_days: {}, replacing: ANY)
    days = valid_days!(days)
    tag_days = valid_tag_days!(tag_days, days)
    raise Invalid, "give the days for at least one of #{DeadlinePolicy::TERMS.join(', ')}" if days.empty? && tag_days.empty?

    record!({ active: true, days:, tag_days: }, Audit::Actions::DEADLINE_POLICY_SET, actor, replacing)
  end

  # Ends every deadline. Returns whether there was a policy.
  def turn_off!(actor:, replacing: ANY) = !record!({ active: false, days: {}, tag_days: {} }, Audit::Actions::DEADLINE_POLICY_TURNED_OFF, actor, replacing).nil?

  # Whether DeadlineJob has something to do: two index probes.
  def due?(now: Time.current)
    DeadlineQueueEntry.exists? || HostDeadlines.exists?(next_due_at: ...now)
  end

  # Works hosts out until the queue is empty or the time is up. Returns whether anything is left.
  def work!(seconds: 40, batch: BATCH)
    stop = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    queue_passed!
    loop do
      return false if Sync.next_batch!(batch).zero?
      return true if Process.clock_gettime(Process::CLOCK_MONOTONIC) > stop
    end
  end

  # The hosts whose next deadline has passed since they were counted.
  def queue_passed!(now: Time.current)
    connection.exec_update(ApplicationRecord.sanitize_sql_array([ <<~SQL.squish, now ]), "Deadlines passed")
      INSERT INTO deadline_queue (host_id)
      SELECT h.host_id FROM host_deadlines h WHERE h.next_due_at < ? AND NOT EXISTS (SELECT 1 FROM deadline_queue q WHERE q.host_id = h.host_id)
    SQL
  end

  # The hosts that have no counts yet and are in no queue: one that joined since the policy, or came back, with nothing that a trigger
  # looks at. Without a policy there are none.
  def queue_missing!
    connection.exec_update(<<~SQL.squish, "Deadlines missing")
      INSERT INTO deadline_queue (host_id)
      SELECT h.id FROM hosts h WHERE h.enrollment_state <> 'retired' AND COALESCE((SELECT p.active FROM deadline_policies p ORDER BY p.id DESC LIMIT 1), false)
         AND NOT EXISTS (SELECT 1 FROM host_deadlines d WHERE d.host_id = h.id) AND NOT EXISTS (SELECT 1 FROM deadline_queue q WHERE q.host_id = h.id)
    SQL
  end

  # Every host again, as a routine look (kind 0): a new policy, and once a day, so that nothing a trigger could not see stays wrong for longer.
  def queue_fleet! = connection.exec_update(ENQUEUE_FLEET, "Deadlines queue fleet")

  # Whether CISA's list is old, or was never loaded: a finding can then be known to be exploited without this server knowing.
  # A finding on the list whose flag a triage run has yet to set is looked up by itself (LISTED_SQL), so a run in progress
  # says nothing of the others.
  def exploited_stale?(now: Time.current) = Signals::Freshness.status(Signals::KEV, now:).stale

  # Whether an advisory (advisories) names a CVE on CISA's list.
  LISTED_SQL = "EXISTS (SELECT 1 FROM kev_entries c WHERE c.cve_id = ANY (#{AdvisoryCves.sql}))".freeze

  def connection = ApplicationRecord.connection

  def record!(attributes, action, actor, replacing)
    DeadlinePolicy.transaction do
      connection.execute(LOCK) # one change at a time, and none in the middle of a batch
      before = DeadlinePolicy.newest
      return nil if before ? before.slice(*attributes.keys).symbolize_keys == attributes : !attributes[:active]
      raise Changed unless replacing.equal?(ANY) || replacing == before&.id

      policy = DeadlinePolicy.create!(**attributes, created_by: (actor if actor.is_a?(Operator)))
      Audit.record(actor:, action:, target: policy, changes: { "days" => [ before&.days || {}, policy.days ], "tag_days" => [ before&.tag_days || {}, policy.tag_days ] })
      queue_fleet!
      policy
    end
  end
  private_class_method :record!

  def valid_days!(days, where = "")
    unknown = days.keys.map(&:to_s) - DeadlinePolicy::TERMS
    raise Invalid, "#{unknown.first.truncate(40).inspect} is not one of #{DeadlinePolicy::TERMS.join(', ')}" if unknown.any?

    days.to_h do |term, count|
      whole = count.is_a?(Integer) ? count : Integer(count.to_s, 10, exception: false)
      raise Invalid, "#{where}#{term} needs a whole number of days from #{DeadlinePolicy::RANGE.min} to #{DeadlinePolicy::RANGE.max}" unless whole && DeadlinePolicy::RANGE.cover?(whole)

      [ term.to_s, whole ]
    end.sort_by { |term, _| DeadlinePolicy::TERMS.index(term) }.to_h
  end
  private_class_method :valid_days!

  # Only shorter than every host's: a tag can never be used to get more time.
  def valid_tag_days!(tag_days, days)
    raise Invalid, "at most #{DeadlinePolicy::MAX_TAGS} tags can have their own days" if tag_days.size > DeadlinePolicy::MAX_TAGS

    tag_days.to_h do |tag, own|
      raise Invalid, "#{tag.to_s.truncate(40).inspect} is not a tag" unless tag.to_s.match?(Host::TAG_FORMAT)
      raise Invalid, "tag #{tag} has no days" if own.blank?

      own = valid_days!(own, "tag #{tag}: ")
      longer = own.find { |term, count| days[term] && count >= days[term] }
      raise Invalid, "tag #{tag}: #{longer.first} must be shorter than the #{days[longer.first]} days of every host" if longer

      [ tag.to_s, own ]
    end.sort.to_h
  end
  private_class_method :valid_tag_days!
end
