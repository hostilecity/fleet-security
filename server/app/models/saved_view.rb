# A list an operator saved under a name (UX-FLEET #542, FR-6.2): only theirs, and only what the list shows, as the parameters its page
# takes. The page reads them again each time, so a value that is no longer one is ignored, as in any old link. A preference, not a
# change to the fleet, so it is not audited.
class SavedView < ApplicationRecord
  # page => the parameters a view of it may hold.
  PAGES = { "hosts" => FleetList::VIEW_PARAMS }.freeze
  MAX_PER_OPERATOR = 50
  QUERY_MAX = 2000 # the column's
  # Characters that turn the text after them round, which would reach past the name; and what a name of nothing else shows as: nothing.
  DIRECTION = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/
  VISIBLE = /[^\p{C}\p{Z}\p{M}\u115F\u1160\u2800\u3164\uFFA0]/

  belongs_to :operator

  scope :on, ->(page) { where(page:).order(Arel.sql("lower(name)"), :id) }

  validates :page, inclusion: { in: PAGES.keys }
  validates :name, presence: true, length: { maximum: 60 }, format: { without: Host::CONTROL_CHARACTERS }
  validate :holds_only_the_pages_parameters, :is_new_to_its_operator, on: :create
  validate :name_shows, :name_is_free

  # query: the page's query string, as a request sends it. It is kept as the page itself would write it.
  def self.build_for(operator, page:, name:, query:)
    view = new(operator:, page: page.to_s, name: name.to_s)
    view.asked = Rack::Utils.parse_query(query.to_s)
    view.query = FleetList.new(FleetList.parse(query)).view_query if view.page == "hosts"
    view
  rescue ArgumentError, Rack::QueryParser::QueryLimitError # not UTF-8, or far too long
    view.tap { |refused| refused.asked = nil }
  end

  # One operator's views are saved one at a time, so two requests cannot both take the last place.
  def self.save_for(operator, ...)
    operator.with_lock { build_for(operator, ...).tap(&:save) }
  end

  attr_writer :asked

  def name=(value)
    super(value&.gsub(DIRECTION, "")&.squish)
  end

  # Under the same lock as a save, so two views never take one name at once.
  def rename(name)
    operator.with_lock { update(name:) }
  end

  def params = Rack::Utils.parse_query(query)

  # The tab's link: with the view's id, so the tab is still the view's, to rename or delete, once a stored value has stopped being one and
  # the list no longer writes the same query.
  def list_params = params.merge("view" => id.to_s)

  # Whether it is the view of this list. asked: the id in the address, if any; a list whose filters were changed since has none.
  def shown_by?(fleet, asked:) = query == fleet.view_query || (id.to_s == asked && FleetList.new(params.with_indifferent_access).view_query == fleet.view_query)

  private

  def holds_only_the_pages_parameters
    return if PAGES[page].nil?
    return errors.add(:base, "This list could not be read.") if @asked.nil?

    unknown = @asked.keys - PAGES.fetch(page).map(&:to_s)
    errors.add(:base, "A view keeps only the list's own filters and sort.") if unknown.any? || @asked.values.any? { |value| !value.is_a?(String) }
    errors.add(:base, "This list's filters are too long to keep.") if query.to_s.length > QUERY_MAX
  end

  def is_new_to_its_operator
    return if errors.any?
    return errors.add(:base, "Filter, search or sort the list first: this is All hosts.") if query.blank?

    built_in = FleetList::VIEWS.values.find { |_, params| FleetList.new(params).view_query == query }
    same = built_in&.first || operator.saved_views.find_by(page:, query:)&.name
    return errors.add(:base, "This list is already the view “#{same}”.") if same

    errors.add(:base, "You have #{MAX_PER_OPERATOR} views, the most there can be. Delete one first.") if operator.saved_views.count >= MAX_PER_OPERATOR
  end

  def name_shows
    errors.add(:name, "can't be blank") if name.present? && !name.match?(VISIBLE)
  end

  def name_is_free
    return if name.blank? || errors[:name].any?

    taken = FleetList::VIEWS.values.any? { |built_in, _| built_in.casecmp?(name) } || operator.saved_views.where(page:).where("lower(name) = lower(?)", name).where.not(id:).exists?
    errors.add(:name, "is taken by another view") if taken
  end
end
