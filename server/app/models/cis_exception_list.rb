# The Exceptions page (CIS-EXCEPTIONS #550; approved mockup exceptions.html): the current exceptions, those that need a decision
# first and then the newest, or the ended ones, last ended first; of one rule with ?rule=. In keyset pages. A fixed number of
# statements: the two counts, the page, what its rows name, their hosts, and the failures of its suspended ones.
class CisExceptionList
  PER_PAGE = 50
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

  def page
    @page ||= KeysetPage.new(scope: view == "ended" ? scope.where.not(ended_at: nil) : scope.listed(@today), keys:, lookup: CisException, per_page: PER_PAGE, **@cursor)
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

  # { exception id => hosts whose failure counts in full again }, of the page's suspended ones.
  def failing_again
    @failing_again ||= begin
      ids = rows.select(&:suspended?).map(&:id)
      ids.empty? ? {} : scope.where(id: ids).joins(FAILING).group(:id).count
    end
  end

  def filter_params = { view: (view if view == "ended"), rule: rule&.id }.compact

  private

  FAILING = <<~SQL.squish.freeze
    JOIN cis_results r ON r.cis_rule_id = cis_exceptions.cis_rule_id AND r.result = 'fail'
    JOIN hosts h ON h.id = r.host_id AND h.enrollment_state <> 'retired' AND (h.id = cis_exceptions.host_id OR h.tags @> ARRAY[cis_exceptions.tag])
  SQL

  def scope = rule ? CisException.where(cis_rule_id: rule.id) : CisException.all

  def keys
    return [ Key.new(sql: "cis_exceptions.ended_at", descending: true), Key.new(sql: "cis_exceptions.id", descending: true) ] if view == "ended"

    soon = CisException.connection.quote(@today + CisExceptions::EXPIRING_WITHIN)
    [ Key.new(sql: "(cis_exceptions.suspended_at IS NOT NULL OR cis_exceptions.expires_on <= #{soon})", descending: true), Key.new(sql: "cis_exceptions.id", descending: true) ]
  end
end
