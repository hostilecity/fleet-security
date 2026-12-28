# The deliveries as the Alerts page lists them (ALERT-UI #548, mockup alert-deliveries.html): newest first, in keyset pages by
# id, filtered by a text, a result, and a destination. An unknown or malformed value filters nothing.
class AlertDeliveryList
  PER_PAGE = 50
  RESULTS = { "delivered" => %w[delivered], "waiting" => %w[pending sending], "failed" => %w[failed] }.freeze
  SEARCH_MAX = 100

  # The rule as it was named when the message was made, the destination, or one of the hosts the message names (the first 20).
  # The text as JSON writes it is looked for in the whole message first: reading each message as JSON costs ten times that.
  SEARCH_SQL = <<~SQL.squish.freeze
    alert_destinations.name ILIKE :text OR CASE WHEN alert_deliveries.body ILIKE :json THEN
      alert_deliveries.body::jsonb #>> '{rule,name}' ILIKE :text
      OR EXISTS (SELECT 1 FROM jsonb_array_elements(alert_deliveries.body::jsonb -> 'hosts') AS host WHERE host ->> 'name' ILIKE :text) END
  SQL

  attr_reader :text, :result, :destination_id

  def initialize(params)
    value = ->(key) { params[key].is_a?(String) ? params[key] : "" }
    @text = value.(:q).delete("\u0000").squish.first(SEARCH_MAX).presence
    @result = value.(:result) if RESULTS.key?(value.(:result))
    @destination_id, @before, @after = %i[destination before after].map { |key| value.(key)[/\A[1-9]\d{0,17}\z/]&.to_i }
  end

  def filtered? = filter_params.any?

  def filter_params = { q: text, result:, destination: destination_id }.compact

  def rows
    page.first
  end

  # The parameters of the pages beside this one, or nil.
  def newer = ({ after: rows.first.id } if rows.any? && page[1])

  def older = ({ before: rows.last.id } if rows.any? && page[2])

  # Whether the server has any delivery at all, which tells an empty list from one that filters leave empty.
  def any? = rows.any? || AlertDelivery.exists?

  private

  # [rows, whether there are newer ones, whether there are older ones]
  def page
    @page ||= if @after
      found = scope.where(alert_deliveries: { id: (@after + 1).. }).order(:id).limit(PER_PAGE + 1).to_a
      [ found.first(PER_PAGE).reverse, found.size > PER_PAGE, true ]
    else
      found = (@before ? scope.where(alert_deliveries: { id: ...@before }) : scope).order(id: :desc).limit(PER_PAGE + 1).to_a
      [ found.first(PER_PAGE), !@before.nil?, found.size > PER_PAGE ]
    end
  end

  def scope
    rows = AlertDelivery.includes(:alert_destination, :sent_by_operator)
    rows = rows.where(state: RESULTS.fetch(result)) if result
    rows = rows.where(alert_destination_id: destination_id) if destination_id
    rows = rows.joins(:alert_destination).where(SEARCH_SQL, text: pattern(text), json: pattern(ActiveSupport::JSON.encode(text)[1..-2])) if text
    rows
  end

  def pattern(text) = "%#{AlertDelivery.sanitize_sql_like(text)}%"
end
