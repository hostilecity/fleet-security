# Findings of the fleet, or of one host, in pages (API-FINDINGS #553, ADR 0041, FR-6.7): the query the operator API reads, and
# that EXPORT-CSV and CVE-SEARCH reuse. Two orders:
#
# - list: by id, every finding the filter keeps.
# - changes: by when they last changed, deleted ones included (FindingChanges says why none is missed).
#
# A page costs the same wherever it is. A fleet-wide page looks at no more than SPAN rows, in index order, and keeps those
# the filter matches; with a filter that keeps few, a page can so have fewer findings than asked, or none, and still have a
# next one. A host's findings, and those of a CVE's advisories, are read through their own index instead, whole.
#
# Two statements: the page's keys, then the findings with their details (VulnerabilityFinding.with_details). A finding that
# changed in between is read again with the page's conditions: one that no longer meets them is left out, and is later in
# the order of changes.
class FleetFindings
  SPAN = 20_000

  STATES = { "open" => %w[open], "reopened" => %w[reopened], "resolved" => %w[resolved], "active" => %w[open reopened] }.freeze
  BUCKETS = VulnerabilityTriage::BUCKETS.merge("not_triaged" => nil).freeze

  # A finding's key: its place in the order of changes, its id and host, and whether it was deleted.
  Key = Data.define(:tx, :id, :host_id, :deleted)
  # keys: the page's. last: the key to go on after, nil on the last page. position and epoch: FindingChanges', of the
  # snapshot the keys were read in. waiting: changes that have committed are held back from it (FindingChanges), or nil when that is
  # not known.
  Page = Data.define(:keys, :last, :position, :epoch, :waiting) do
    def host_ids = keys.reject(&:deleted).map(&:host_id).uniq
    def deleted = keys.select(&:deleted)
  end

  COLUMNS = %w[id host_id package advisory_id state bucket kev].freeze
  DETAILS = %w[id host_id package architecture source installed_version fixed_version ecosystem state resolution first_seen_at resolved_at reopened_at
               updated_at bucket bucket_rule kev listener pro_fix kept].freeze
  Finding = Data.define(*DETAILS.map(&:to_sym), :advisory_id, :aliases, :severity)

  # host_id: one host's findings. The rest are the filters: state (a key of STATES), bucket (a key of BUCKETS, open findings
  # only), severity, known_exploited (true or false; a finding not triaged yet is neither), package (a binary package), and
  # advisory_ids (rows of advisories: a CVE's, FleetCve.advisory_ids). cisa_due_before: a day; findings of a CVE
  # whose due date in CISA's catalog is before it (KEV-DETAILS #557). overdue: true, the findings past their deadline by the
  # policy in force (SLA-POLICY #551), as Deadlines::State says it.
  def initialize(host_id: nil, state: nil, bucket: nil, severity: nil, known_exploited: nil, package: nil, advisory_ids: nil, cisa_due_before: nil, overdue: nil)
    @host_id = host_id
    @severity = severity
    @advisory_ids = advisory_ids
    @cisa_due_before = cisa_due_before
    @overdue = overdue
    @conditions = {}
    @conditions[:state] = STATES.fetch(state) if state
    if bucket
      @conditions[:bucket] = BUCKETS.fetch(bucket)
      @conditions[:state] = (@conditions[:state] || STATES["active"]) & STATES["active"]
    end
    @conditions[:kev] = known_exploited unless known_exploited.nil?
    @conditions[:package] = package if package
  end

  # The findings with an id above after.
  def list(limit:, after: 0)
    rows = findings.where(VulnerabilityFinding.arel_table[:id].gt(after))
    keys(rows.select(*span_columns("false")), "id", limit)
  end

  # The findings changed or deleted by the transactions from since up to upto (nil: up to this read's own position, which
  # the next pages then pass), after the key [tx, id] of the last page. The filters that a change can move a finding out of
  # (state, bucket, severity, known_exploited, a CVE's advisories) are the caller's to refuse.
  def changes(since:, limit:, upto: nil, after: nil)
    range = lambda do |rows|
      rows = after ? rows.where("(changed_tx, id) > (?, ?)", *after) : rows.where("changed_tx >= ?", since)
      upto ? rows.where("changed_tx < ?", upto) : rows.where("changed_tx < #{FindingChanges::POSITION_SQL}")
    end
    parts = [ range.(findings).select(*span_columns("false")), range.(deletions).select(*deleted_columns) ]
    parts.map! { |part| part.order(:changed_tx, :id).limit(SPAN) } unless whole?
    keys(parts.map { |part| "(#{part.to_sql})" }.join(" UNION ALL "), "tx, id", limit, upto:)
  end

  # The findings of a page's keys, in its order, each with its details and its advisory. upto: as given to changes, or its
  # page's position.
  def details(page, upto: nil)
    ids = page.keys.reject(&:deleted).map(&:id)
    return [] if ids.empty?

    rows = matching(VulnerabilityFinding.with_details.where(id: ids), VulnerabilityFinding.where(id: ids)).joins(:advisory)
    rows = rows.where("vulnerability_findings.changed_tx < ?", upto) if upto
    found = rows.pluck(*DETAILS.map { |name| "vulnerability_findings.#{name}" }, "advisories.advisory_id", "advisories.aliases", "advisories.severity")
                .to_h { |values| [ values.first, Finding.new(*values) ] }
    ids.filter_map { |id| found[id] }
  end

  private

  # Whether the rows are read whole through an index of their own (a host's, or a CVE's), not a span at a time.
  def whole? = !@host_id.nil? || !@advisory_ids.nil?

  def findings
    rows = VulnerabilityFinding.all
    rows = rows.where(host_id: @host_id) if @host_id
    @advisory_ids ? rows.where(advisory_id: @advisory_ids) : rows
  end

  def deletions = @host_id ? FindingDeletion.where(host_id: @host_id) : FindingDeletion.all

  # Whether an advisory names a CVE due before :day. Its names are looked up in one hash of the catalog's: IS TRUE keeps the
  # planner from turning it into a join. The hash holds for the catalog's size, about 1,800 entries. At the import's limit of
  # 50,000 PostgreSQL drops it and a page takes minutes, where a plain join took 263 ms (review of #646).
  DUE_SQL = "EXISTS (SELECT 1 FROM unnest(advisories.aliases || advisories.advisory_id) name WHERE (name IN (#{KevEntry::NAMES_DUE_BEFORE_SQL})) IS TRUE)".freeze

  # Whether a finding is open and its deadline has passed, on a host worked out by the newest policy: two unique-index probes a row.
  OVERDUE_SQL = <<~SQL.squish.freeze
    vulnerability_findings.bucket = #{VulnerabilityTriage::BUCKETS.fetch('fix')} AND EXISTS (SELECT 1 FROM finding_deadlines d JOIN host_deadlines h ON h.host_id = d.host_id
             WHERE d.finding_id = vulnerability_findings.id AND d.ended_at IS NULL AND d.due_at < :now AND h.policy_id = (SELECT max(p.id) FROM deadline_policies p))
  SQL

  # The rows the filters keep. from: findings whose advisories include those of all the rows. Only these are asked whether they
  # are due, by primary key: looking the catalog's CVEs up among all advisories took from 50 ms to a minute, by the state of
  # that table's statistics and of its index on aliases (review of #646).
  def matching(rows, from)
    rows = rows.where(@conditions) if @conditions.any?
    rows = rows.where(advisory_id: Advisory.where(id: from.select(:advisory_id)).where(DUE_SQL, day: @cisa_due_before).select(:id)) if @cisa_due_before
    rows = rows.where(OVERDUE_SQL, now: Time.current) if @overdue
    @severity ? rows.where(Advisory.where("advisories.id = vulnerability_findings.advisory_id").where(severity: @severity).arel.exists) : rows
  end

  def span_columns(deleted) = [ "changed_tx AS tx", *COLUMNS, "#{deleted} AS deleted" ]
  def deleted_columns = [ "changed_tx AS tx", "id", "host_id", "package", "NULL::bigint", "NULL::varchar", "NULL::smallint", "NULL::boolean", "true" ]

  # Page#waiting. Over the fleet it is not looked for, and NULL, while the index is missing: every page of a listing would
  # read the whole table for it. A host's or a CVE's findings are few, by their own index.
  def waiting_sql
    waiting = [ findings, deletions ].map { |rows| "EXISTS (#{rows.where(FindingChanges::WAITING_SQL).select('1').to_sql})" }.join(" OR ")
    whole? ? "(#{waiting})" : "CASE WHEN #{FindingChanges::INDEX_READY_SQL} THEN #{waiting} END"
  end

  # The page's keys and the position, in one statement and so one snapshot. span is MATERIALIZED, so a host's or a CVE's
  # rows are found by their index and then sorted, never by walking the primary key until enough of them turn up.
  def keys(rows, order, limit, upto: nil)
    take = limit + 1
    span = whole? ? nil : [ SPAN, (take if @conditions.empty? && @severity.nil? && @cisa_due_before.nil? && !@overdue) ].compact.min
    from = rows.is_a?(String) ? rows : rows.to_sql
    from = "SELECT * FROM (#{from}) rows ORDER BY #{order} LIMIT #{span}" if span
    spanned = VulnerabilityFinding.unscoped.from("span vulnerability_findings")
    picked = matching(spanned, spanned).order(Arel.sql(order)).limit(take).select("tx, id, host_id, deleted")
    row = VulnerabilityFinding.connection.select_all(<<~SQL.squish).cast_values.first
      WITH span AS MATERIALIZED (#{from}), picked AS MATERIALIZED (#{picked.to_sql})
      SELECT #{FindingChanges::POSITION_SQL}, #{FindingChanges::EPOCH_SQL}, (SELECT count(*) FROM span),
             #{waiting_sql}, (SELECT ARRAY[tx, id] FROM span ORDER BY #{order.gsub(/\w+/, '\0 DESC')} LIMIT 1),
             ARRAY(SELECT tx FROM picked ORDER BY #{order}), ARRAY(SELECT id FROM picked ORDER BY #{order}),
             ARRAY(SELECT host_id FROM picked ORDER BY #{order}), ARRAY(SELECT deleted FROM picked ORDER BY #{order})
    SQL
    position, epoch, seen, waiting, end_of_span, *columns = row
    keys = columns.transpose.map { |values| Key.new(*values) }
    page = keys.first(limit)
    last = page.last && [ page.last.tx, page.last.id ] if keys.size > limit
    last ||= end_of_span if span && seen >= span
    Page.new(keys: page, last:, position: upto || position, epoch: FindingChanges.epoch_digest(epoch), waiting:)
  end
end
