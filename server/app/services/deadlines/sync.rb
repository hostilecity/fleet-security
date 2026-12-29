module Deadlines
  # Brings the deadlines of up to a batch of queued hosts in line with their findings and the policy in force (SLA-POLICY #551,
  # ADR 0051), in one transaction of a fixed number of statements: which ended and how (END_SQL), which are new or have
  # other days (OPEN_SQL), and the hosts' counts (COUNT_SQL). It works from what is stored, so a run done twice, late or after
  # a crash gives the same.
  #
  # One batch at a time (Deadlines::LOCK), and the queue's rows are read before the findings: a change that commits later has
  # queued its host again.
  class Sync
    # The hosts' days, expanded in Ruby (DeadlinePolicy#terms_for) to one row for each host and term.
    TERMS = "terms AS MATERIALIZED (SELECT * FROM unnest(ARRAY[:term_hosts]::bigint[], ARRAY[:terms]::text[], ARRAY[:term_days]::integer[], ARRAY[:term_tags]::text[]) t(host_id, term, days, tag))".freeze
    # DeadlinePolicy::SEVERITY_TERMS.
    SEVERITY_TERM = "CASE a.severity WHEN 'unknown' THEN 'medium' ELSE a.severity END".freeze
    # The findings that have a deadline now, each with the shorter of its two terms. A fix that was there before its time was
    # recorded has no fix_since: it was there when the finding was last written, so that is the latest it can count from.
    WANTED = <<~SQL.squish.freeze
      wanted AS MATERIALIZED (
        SELECT f.id AS finding_id, f.host_id, f.advisory_id, COALESCE(f.fix_since, f.updated_at) AS started_at, f.fix_since IS NOT NULL AS start_exact,
               COALESCE(f.kev, false) AS known_exploited, w.*
          FROM vulnerability_findings f
          JOIN advisories a ON a.id = f.advisory_id
          LEFT JOIN terms s ON s.host_id = f.host_id AND s.term = #{SEVERITY_TERM}
          LEFT JOIN terms k ON k.host_id = f.host_id AND k.term = 'known_exploited' AND f.kev
          CROSS JOIN LATERAL (SELECT CASE WHEN k.days <= COALESCE(s.days, k.days) THEN k.term ELSE s.term END AS term,
                                     CASE WHEN k.days <= COALESCE(s.days, k.days) THEN k.tag ELSE s.tag END AS tag,
                                     LEAST(k.days, s.days) AS days) w
         WHERE f.host_id = ANY (ARRAY[:hosts]::bigint[]) AND f.bucket = 1 AND w.days IS NOT NULL)
    SQL

    # The open deadlines that none of the wanted ones continues: when each ended, why, and how. A finding that resolved and
    # came back since is one of these, and gets a new deadline in OPEN_SQL.
    # - days_now: what the policy in force gives it, for one that ended under it before its host was worked out.
    # - Met only on known facts. While CISA's list is old or missing (:exploited_unsure), a finding may be known to be
    #   exploited without this server knowing: then it is met only by that shorter day too.
    END_SQL = <<~SQL.squish.freeze
      WITH #{TERMS}, #{WANTED}, gone AS (
        SELECT d.id, d.started_at, d.start_exact, d.known_exploited, d.due_at, d.policy_id, LEAST(k.days, s.days) AS days_now, e.days AS exploited_days, x.why,
               CASE x.why WHEN 'policy' THEN CASE WHEN d.policy_id = :policy THEN :now::timestamp ELSE :policy_from::timestamp END
                          WHEN 'not_due' THEN LEAST(f.updated_at, :now::timestamp) WHEN 'retired' THEN :now::timestamp
                          ELSE COALESCE(f.resolved_at, :now::timestamp) END AS at
          FROM finding_deadlines d
          LEFT JOIN wanted w ON w.finding_id = d.finding_id AND w.start_exact = d.start_exact AND (w.started_at = d.started_at OR NOT d.start_exact)
          LEFT JOIN vulnerability_findings f ON f.id = d.finding_id
          LEFT JOIN advisories a ON a.id = d.advisory_id
          LEFT JOIN terms s ON s.host_id = d.host_id AND s.term = #{SEVERITY_TERM}
          LEFT JOIN terms k ON k.host_id = d.host_id AND k.term = 'known_exploited' AND d.known_exploited
          LEFT JOIN terms e ON e.host_id = d.host_id AND e.term = 'known_exploited'
          CROSS JOIN LATERAL (SELECT f.state = 'resolved' OR (f.resolved_at >= d.started_at AND f.reopened_at >= f.resolved_at) AS resolved) r
          CROSS JOIN LATERAL (SELECT CASE
            WHEN d.policy_id <> :policy AND LEAST(k.days, s.days) IS NULL AND (r.resolved IS NOT TRUE OR f.resolved_at >= :policy_from::timestamp)
                 AND NOT d.host_id = ANY (ARRAY[:retired]::bigint[]) THEN 'policy'
            WHEN f.state = 'resolved' THEN f.resolution
            WHEN f.id IS NULL OR r.resolved THEN 'unknown'
            WHEN d.host_id = ANY (ARRAY[:retired]::bigint[]) THEN 'retired'
            WHEN f.bucket = 1 AND LEAST(k.days, s.days) IS NULL THEN 'policy'
            ELSE 'not_due' END AS why) x
         WHERE d.host_id = ANY (ARRAY[:hosts]::bigint[]) AND d.ended_at IS NULL AND w.finding_id IS NULL),
      judged AS (
        SELECT g.*, CASE WHEN g.policy_id <> :policy AND g.at >= :policy_from::timestamp AND g.days_now IS NOT NULL THEN g.started_at + g.days_now * interval '1 day' ELSE g.due_at END AS due
          FROM gone g)
      UPDATE finding_deadlines d
         SET ended_at = GREATEST(j.at, j.started_at), ended_why = j.why, due_at = j.due,
             outcome = CASE WHEN j.why NOT IN ('fixed', 'removed', 'unknown') THEN 'none'
                            WHEN j.at > j.due THEN 'missed'
                            WHEN j.why = 'unknown' OR NOT j.start_exact THEN 'unknown'
                            WHEN :exploited_unsure AND NOT j.known_exploited AND j.at > j.started_at + j.exploited_days * interval '1 day' THEN 'unknown'
                            ELSE 'met' END,
             overdue_since = COALESCE(d.overdue_since, CASE WHEN j.at > j.due THEN j.due END),
             overdue_policy_id = COALESCE(d.overdue_policy_id, CASE WHEN j.at > j.due THEN d.policy_id END)
        FROM judged j
       WHERE d.id = j.id AND d.ended_at IS NULL
    SQL

    # The new deadlines, and the open ones whose days changed or whose day has passed. An open one counts on from its own start.
    # One that was already overdue before the change, by the days it had then, keeps since when.
    OPEN_SQL = <<~SQL.squish.freeze
      WITH #{TERMS}, #{WANTED}
      INSERT INTO finding_deadlines AS d (finding_id, host_id, advisory_id, started_at, start_exact, known_exploited, term, tag, days, due_at, policy_id, overdue_since, overdue_policy_id)
      SELECT w.finding_id, w.host_id, w.advisory_id, w.started_at, w.start_exact, w.known_exploited, w.term, w.tag, w.days, n.due, :policy,
             CASE WHEN n.due < :now::timestamp THEN n.due END, CASE WHEN n.due < :now::timestamp THEN :policy END
        FROM wanted w CROSS JOIN LATERAL (SELECT w.started_at + w.days * interval '1 day' AS due) n
       ORDER BY w.finding_id
      ON CONFLICT (finding_id) WHERE ended_at IS NULL DO UPDATE
         SET known_exploited = EXCLUDED.known_exploited, term = EXCLUDED.term, tag = EXCLUDED.tag, days = EXCLUDED.days,
             due_at = d.started_at + EXCLUDED.days * interval '1 day', policy_id = EXCLUDED.policy_id,
             overdue_since = COALESCE(d.overdue_since, #{WAS_OVERDUE = "CASE WHEN d.due_at < CASE WHEN d.policy_id = :policy THEN :now::timestamp ELSE :policy_from::timestamp END THEN d.due_at END"},
                                      CASE WHEN d.started_at + EXCLUDED.days * interval '1 day' < :now::timestamp THEN d.started_at + EXCLUDED.days * interval '1 day' END),
             overdue_policy_id = COALESCE(d.overdue_policy_id, CASE WHEN #{WAS_OVERDUE} IS NOT NULL THEN d.policy_id END,
                                          CASE WHEN d.started_at + EXCLUDED.days * interval '1 day' < :now::timestamp THEN :policy END)
       WHERE (d.known_exploited, d.term, d.tag, d.days) IS DISTINCT FROM (EXCLUDED.known_exploited, EXCLUDED.term, EXCLUDED.tag, EXCLUDED.days)
          OR (d.overdue_since IS NULL AND d.due_at < :now::timestamp)
    SQL

    COUNT_SQL = <<~SQL.squish.freeze
      WITH #{TERMS}
      INSERT INTO host_deadlines AS h (host_id, policy_id, overdue, overdue_known_exploited, due, due_unless_listed, start_unknown, next_due_at, counted_at)
      SELECT i.id, :policy, count(d.id) FILTER (WHERE d.due_at < :now::timestamp), count(d.id) FILTER (WHERE d.due_at < :now::timestamp AND d.known_exploited),
             count(d.id) FILTER (WHERE d.due_at >= :now::timestamp AND d.start_exact),
             count(d.id) FILTER (WHERE d.due_at >= :now::timestamp AND d.start_exact AND NOT d.known_exploited AND e.days < d.days),
             count(d.id) FILTER (WHERE d.due_at >= :now::timestamp AND NOT d.start_exact),
             min(d.due_at) FILTER (WHERE d.due_at >= :now::timestamp), :now::timestamp
        FROM unnest(ARRAY[:fleet]::bigint[]) i(id) LEFT JOIN finding_deadlines d ON d.host_id = i.id AND d.ended_at IS NULL
             LEFT JOIN terms e ON e.host_id = i.id AND e.term = 'known_exploited'
       GROUP BY i.id ORDER BY i.id
      ON CONFLICT (host_id) DO UPDATE SET policy_id = EXCLUDED.policy_id, overdue = EXCLUDED.overdue, overdue_known_exploited = EXCLUDED.overdue_known_exploited,
        due = EXCLUDED.due, due_unless_listed = EXCLUDED.due_unless_listed, start_unknown = EXCLUDED.start_unknown, next_due_at = EXCLUDED.next_due_at, counted_at = EXCLUDED.counted_at
    SQL

    # Takes the next hosts from the queue. Returns how many.
    def self.next_batch!(size = BATCH)
      ApplicationRecord.transaction do
        ApplicationRecord.connection.execute(LOCK)
        ApplicationRecord.uncached do
          rows = DeadlineQueueEntry.order(:id).limit(QUEUE_ROWS).pluck(:id, :host_id)
          hosts = rows.map(&:last).uniq.first(size)
          next 0 if hosts.empty?

          DeadlineQueueEntry.where(id: rows.filter_map { |id, host| id if hosts.include?(host) }).delete_all
          new(hosts).call
          hosts.size
        end
      end
    end

    def initialize(host_ids, now: Time.current)
      @host_ids = host_ids
      @now = now
    end

    def call
      policy = DeadlinePolicy.newest or return
      hosts = Host.where(id: @host_ids).order(:id).pluck(:id, :tags, :enrollment_state)
      fleet = hosts.reject { |_, _, state| state == "retired" }
      terms = policy.active ? fleet.flat_map { |id, tags, _| policy.terms_for(tags).values.map { |term| [ id, *term.to_h.values_at(:term, :days, :tag) ] } } : []
      columns = terms.transpose.presence || [ [], [], [], [] ]
      binds = { hosts: hosts.map(&:first), retired: hosts.map(&:first) - fleet.map(&:first), fleet: fleet.map(&:first),
                term_hosts: columns[0], terms: columns[1], term_days: columns[2], term_tags: columns[3],
                policy: policy.id, policy_from: policy.created_at, now: @now, exploited_unsure: Deadlines.exploited_unsure?(now: @now) }
      run(END_SQL, binds)
      run(OPEN_SQL, binds) if terms.any?
      counted = policy.active ? fleet.map(&:first) : []
      run(COUNT_SQL, binds) if counted.any?
      gone = hosts.map(&:first) - counted
      HostDeadlines.where(host_id: gone).delete_all if gone.any?
    end

    private

    def run(sql, binds)
      # An empty list is written as NULL, which ARRAY[...] would make one element of.
      used = binds.select { |name, _| sql.include?(":#{name}") }
      empty, given = used.partition { |_, value| value == [] }
      sql = empty.reduce(sql) { |text, (name, _)| text.gsub("ARRAY[:#{name}]", "'{}'") }
      ApplicationRecord.connection.exec_update(ApplicationRecord.sanitize_sql_array([ sql, given.to_h ]), "Deadlines")
    end
  end
end
