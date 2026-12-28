# How an operator wants the fleet list drawn (UX-FLEET #542, FR-6.2): its row height and its columns beside the host, remembered on
# their own row (operators.list_layouts). Anything stored that is no longer a choice is left out.
class FleetLayout
  PAGE = "hosts".freeze
  DENSITIES = { "comfortable" => "Comfortable", "compact" => "Compact" }.freeze
  # In the order they are drawn: { key => [name, the sort its heading asks for] }.
  COLUMNS = {
    "exposure" => [ "Exposure", "exposure" ],
    "work" => [ "Work", "work" ],
    "cis" => [ "CIS checks", "cis" ],
    "distribution" => [ "Distribution", "distribution" ],
    "agent" => [ "Agent", "status" ],
    "tags" => [ "Tags", "tags" ],
    "version" => [ "Agent version", "agent" ],
    "reports" => [ "Last report", nil ]
  }.freeze
  # The columns a narrow page drops though they are chosen, and that say something to qualify the others (application.css, "No room").
  DROPPED = %w[cis distribution].freeze
  DEFAULT_COLUMNS = %w[exposure work cis distribution agent].freeze

  attr_reader :density, :columns

  def self.of(operator)
    stored = operator.list_layouts[PAGE]
    stored = {} unless stored.is_a?(Hash)
    new(density: stored["density"], columns: stored["columns"])
  end

  def initialize(density: nil, columns: nil)
    @density = DENSITIES.key?(density) ? density : DENSITIES.keys.first
    @columns = columns.is_a?(Array) ? COLUMNS.keys & columns : DEFAULT_COLUMNS
  end

  # Changes what is given and keeps the rest, under the operator's row lock, so a height and a column chosen at once are both kept.
  def self.update!(operator, density: nil, columns: nil)
    operator.with_lock do
      now = of(operator)
      layout = new(density: density || now.density, columns: columns || now.columns)
      operator.update!(list_layouts: operator.list_layouts.merge(PAGE => { "density" => layout.density, "columns" => layout.columns }))
      layout
    end
  end

  def compact? = density == "compact"
  def show?(column) = columns.include?(column)
end
