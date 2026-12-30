module Alerts
  # A delivery's JSON (FR-6.5, ADR 0042): docs/api/alerts/message.schema.json is its contract. It carries counts, names,
  # and links to the dashboard; never a secret, and no text an agent wrote beyond host names. The lists are cut at LISTED,
  # and the counts beside them say how many there are.
  module Message
    SCHEMA_VERSION = 1
    LISTED = 20
    SUBJECTS_PER_HOST = 5
    CVES = 20
    # In the details of a CIS failure told because no exception covers it any more (CisFailures). A message counts these.
    EXCEPTION_ENDED = "exception_ended".freeze

    module_function

    # What batches of one kind say to a rule with these tags and this minimum severity, or nil when it takes none of their
    # events. before: leaves out the events from then on (when its destination was paused), or nil. digest_of: a rule's id, whose
    # digest entries say so for each batch.
    def content(kind, batch_ids, **filter)
      about(kind, events(batch_ids, **filter))
    end

    # What a day's batches say, { kind => batch ids }: the totals and first hosts of all of it, and in alerts what each kind
    # says, as a message about that kind alone would.
    def digest_content(batches, **filter)
      alerts = batches.filter_map { |kind, ids| content(kind, ids, **filter) }
      return nil if alerts.empty?

      about(DIGEST, events(batches.values.flatten, **filter)).merge(subject_count: alerts.sum { |alert| alert[:subject_count] }, subjects: [], alerts:)
    end

    def events(batch_ids, tags:, min_severity:, before: nil, digest_of: nil)
      events = AlertEvent.where(alert_batch_id: batch_ids, severity: min_severity..)
      if before
        told = AlertEvent.where(occurred_at: ...before)
        told = told.or(AlertEvent.where(occurred_at: AHEAD.from_now..)) if before < AHEAD.from_now # the clock was set back after them, and then came the pause
        events = events.merge(told)
      end
      events = events.where("NOT EXISTS (SELECT 1 FROM alert_digest_entries e WHERE e.alert_rule_id = ? AND e.alert_batch_id = alert_events.alert_batch_id AND e.events_before <= alert_events.occurred_at)", digest_of) if digest_of
      events = events.where(host_id: Host.where("hosts.tags && ARRAY[?]::varchar[]", tags).select(:id)) if tags.any?
      events
    end

    def about(kind, events)
      count, hosts, subjects, severity, first, last, cleared = events.pick(
        Arel.sql("count(*)"), Arel.sql("count(DISTINCT host_id)"), Arel.sql("count(DISTINCT subject) FILTER (WHERE subject <> '')"), Arel.sql("max(severity)"),
        Arel.sql("min(occurred_at)"), Arel.sql("max(occurred_at)"), Arel.sql("count(cleared_at)"))
      return nil if count.zero?

      details = kind == DIGEST ? [] : subjects_of(kind, events)
      { kind:, severity: SEVERITIES.key(severity), url: page(kind), first_event_at: time(first), last_event_at: time(last), event_count: count,
        cleared_count: cleared, host_count: hosts, hosts: hosts_of(kind, events), subject_count: subjects, subjects: details }
    end

    def test_content = { kind: TEST, severity: "low", url: url(:root), first_event_at: nil, last_event_at: nil, event_count: 0, cleared_count: 0, host_count: 0, hosts: [],
                         subject_count: 0, subjects: [] }

    def body(uid:, content:, rule:, now:)
      ActiveSupport::JSON.encode({ schema_version: SCHEMA_VERSION, id: uid, created_at: time(now), rule: rule && { id: rule.id, name: rule.name }, **content })
    end

    # A message to send again: the same but for its id and when it was made.
    def renewed(body, uid:, now:) = ActiveSupport::JSON.encode(JSON.parse(body).merge("id" => uid, "created_at" => time(now)))

    # The first hosts by when their first event was raised, each with the ids of its first subjects.
    def hosts_of(kind, events)
      listed = events.where.not(host_id: nil).group(:host_id).order(Arel.sql("min(occurred_at), host_id")).limit(LISTED)
                     .pluck(:host_id, Arel.sql("count(*)"), Arel.sql("count(cleared_at)"))
      hosts = Host.where(id: listed.map(&:first)).pluck(:id, :name).to_h
      seen = kind == HOST_OFFLINE ? HostLiveness.where(host_id: hosts.keys).pluck(:host_id, :last_seen_at).to_h : {}
      own = kind == DIGEST ? {} : first_subjects(kind, events.where(host_id: hosts.keys))
      listed.filter_map do |id, count, cleared|
        next unless hosts.key?(id)

        { id:, name: hosts[id], url: url(:host, id), event_count: count, cleared: cleared == count, subjects: own.fetch(id, []), last_seen_at: (time(seen[id]) if seen.key?(id)) }.compact
      end
    end

    # { host id => [subject id as the message names it] }, at most SUBJECTS_PER_HOST each.
    def first_subjects(kind, events)
      ranked = events.where.not(subject: "").select(:host_id, :subject, "row_number() OVER (PARTITION BY host_id ORDER BY severity DESC, id) AS position")
      pairs = AlertEvent.from(ranked, :alert_events).where("position <= ?", SUBJECTS_PER_HOST).order(:host_id, Arel.sql("position")).pluck(:host_id, :subject)
      names = names(kind, pairs.map(&:last).uniq)
      pairs.each_with_object({}) { |(host_id, subject), all| (all[host_id] ||= []) << names.fetch(subject, subject) }
    end

    # The first subjects, the most severe and most widespread first.
    def subjects_of(kind, events)
      rows = events.where.not(subject: "").group(:subject).order(Arel.sql("max(severity) DESC, count(*) DESC, subject")).limit(LISTED)
                   .pluck(:subject, Arel.sql("max(severity)"), Arel.sql("count(*)"), Arel.sql("(array_agg(details ORDER BY id))[1]"),
                          Arel.sql("count(*) FILTER (WHERE jsonb_exists(details, '#{EXCEPTION_ENDED}'))"))
      about = descriptions(kind, rows.map(&:first))
      rows.map do |subject, severity, count, details, uncovered|
        ended = { exception_ended_count: uncovered } if uncovered.positive?
        { id: subject, severity: SEVERITIES.key(severity), event_count: count, **ended.to_h, **details.except(EXCEPTION_ENDED).symbolize_keys, **about.fetch(subject, {}) }
      end
    end

    def names(kind, subjects) = descriptions(kind, subjects, brief: true).transform_values { |about| about.fetch(:id) }

    # { subject => what the message says of it }. brief: its id only.
    def descriptions(kind, subjects, brief: false)
      case kind
      when KNOWN_EXPLOITED then advisories(subjects, brief:)
      when CIS_FAILED
        CisRule.includes(:current_version).where(id: subjects).to_h { |rule| [ rule.id.to_s, { id: rule.key, title: rule.current_version.title, url: url(:rule, rule.id) } ] }
      else {}
      end
    end

    # The advisory's id, its own severity, and those of its CVEs that CISA lists as exploited.
    def advisories(ids, brief:)
      rows = Advisory.where(id: ids).pluck(:id, :advisory_id, :severity, Arel.sql(AdvisoryCves::ADVISORIES_SQL))
      listed = brief ? Set.new : KevEntry.where(cve_id: rows.flat_map(&:last).uniq).pluck(:cve_id).to_set
      rows.to_h { |id, name, severity, cves| [ id.to_s, { id: name, advisory_severity: severity, cves: cves.select { |cve| listed.include?(cve) }.first(CVES) } ] }
    end

    PAGES = { KNOWN_EXPLOITED => :risk, HOST_OFFLINE => :hosts, CIS_FAILED => :compliance, DATA_STALE => :data_sources, ROLLOUT_HALTED => :agents, JOB_FAILED => :failed_jobs, DIGEST => :root }.freeze

    def page(kind) = kind == HOST_OFFLINE ? url(:hosts, status: "offline") : url(PAGES.fetch(kind))

    def url(route, *args, **query) = Rails.application.routes.url_helpers.public_send(:"#{route}_url", *args, **query, **Alerts.dashboard)

    def time(at) = at&.utc&.iso8601

    private_class_method :events, :about, :hosts_of, :first_subjects, :subjects_of, :names, :descriptions, :advisories, :page, :url, :time
  end
end
