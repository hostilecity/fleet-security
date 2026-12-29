# The Exceptions page (CIS-EXCEPTIONS #550; approved mockup exceptions.html): the current exceptions, those that need a decision
# first and then the newest, or the ended ones, last ended first; of one rule with ?rule=. In keyset pages. A fixed number of
# statements: the two counts, the page, what its rows name, their hosts, and the failures of its suspended ones, which are
# counted only where the exception is on COUNTED hosts or fewer: a tag can be on the whole fleet.
class CisExceptionList
  PER_PAGE = 50
  COUNTED = 500
  VIEWS = %w[current ended].freeze
  Key = KeysetPage::Key

  attr_reader :view, :rule

  def initialize(params = {}, today: Date.current)
    @today = today
    @view = params[:view] == "ended" ? "ended" : "current"
    @rule = CisRule.includes(:current_version).find_by(id: params[:rule]) if params[:rule].to_s.match?(/\A[1-9]\d{0,17}\z/)
    @cursor = KeysetPage.cursor(params)
  end

  # { view => exceptions }, of the rule if one is asked for.
  def counts = @counts ||= { "current" => scope.listed(@today).count, "ended" => scope.where.not(ended_at: nil).count }

  # The exceptions of the view, unordered; an export reads them too (#556).
  def entries = view == "ended" ? scope.where.not(ended_at: nil) : scope.listed(@today)

  def page
    @page ||= KeysetPage.new(scope: entries, keys:, lookup: CisException, per_page: PER_PAGE, **@cursor)
  end

  def rows
    @rows ||= page.rows.tap do |rows|
      ActiveRecord::Associations::Preloader.new(records: rows, associations: [ :host, :created_by, :ended_by, { cis_rule: :current_version } ]).call
    end
  end

  # [[whether it needs a decision, exceptions]] of the page, in order.
  def groups = rows.chunk_while { |a, b| a.due?(@today) == b.due?(@today) }.map { |part| [ part.first.due?(@today), part ] }

  def due_count = @due_count ||= scope.due(@today).count

  # { exception id => hosts it covers }, nil while they are being counted.
  def hosts = @hosts ||= CisExceptionHost.counts_by_exception(rows.select(&:current?).map(&:id))

  # { exception id => hosts whose failure counts in full again }, of the page's suspended ones; nil for one on more than COUNTED
  # hosts, whose number is on its own page.
  def failing_again
    @failing_again ||= begin
      ids = rows.select(&:suspended?).map(&:id)
      ids.empty? ? {} : CisException.connection.select_rows(CisException.sanitize_sql_array([ FAILING, { limit: COUNTED + 1, ids: } ])).to_h { |id, hosts, failing| [ id, (failing if hosts <= COUNTED) ] }
    end
  end

  def filter_params = { view: (view if view == "ended"), rule: rule&.id }.compact

  private

  # The result is a subquery and not a join, so it is one index lookup for each host: a join read every failure of the fleet.
  FAILING = <<~SQL.squish.freeze
    SELECT e.id, count(t.id),
           count(*) FILTER (WHERE (SELECT r.result FROM cis_results r WHERE r.host_id = t.id AND r.cis_rule_id = e.cis_rule_id) = 'fail')
      FROM cis_exceptions e
      LEFT JOIN LATERAL (
        (SELECT h.id FROM hosts h WHERE h.id = e.host_id AND h.enrollment_state <> 'retired')
        UNION ALL
        (SELECT h.id FROM hosts h WHERE h.tags @> ARRAY[e.tag] AND h.enrollment_state <> 'retired' LIMIT :limit)
      ) t ON true
     WHERE e.id IN (:ids) GROUP BY e.id
  SQL

  def scope = rule ? CisException.where(cis_rule_id: rule.id) : CisException.all

  def keys
    return [ Key.new(sql: "cis_exceptions.ended_at", descending: true), Key.new(sql: "cis_exceptions.id", descending: true) ] if view == "ended"

    soon = CisException.connection.quote(@today + CisExceptions::EXPIRING_WITHIN)
    [ Key.new(sql: "(cis_exceptions.suspended_at IS NOT NULL OR cis_exceptions.expires_on <= #{soon})", descending: true), Key.new(sql: "cis_exceptions.id", descending: true) ]
  end
end
