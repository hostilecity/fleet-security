module Exports
  # What a kind of export reads: a page's filters, applied by the page's own query objects, in batches after a position (keyset, so a
  # batch costs the same wherever it is). A file is not one moment: each row is as it was when its batch was read, and says when
  # its host was evaluated.
  #
  # A source has: columns, their names; batch(position), with position nil for the first; title, in words; file_stem. Its filters are the ones the page would apply, by the names the page gives them.
  class Source
    # rows: one array a row, in the order of columns, of texts, numbers, true or false, times, dates, lists, hashes and nil for what
    # is not known. after: the position of the next batch, nil on the last.
    Batch = Data.define(:rows, :after)

    # The names of the filters it takes from a page. Others are dropped.
    def self.filters = []

    attr_reader :filters

    def initialize(filters = {})
      filters = filters.to_h.stringify_keys.slice(*self.class.filters.map(&:to_s))
      @filters = filters.select { |_, value| value.present? }.transform_values { |value| value.to_s.first(FILTER_MAX) }
    end
    FILTER_MAX = 254

    # Those that narrow the file beyond what its title says: { name => value }.
    def conditions = filters

    # What a reader would miss, since it leaves no row: { "not_evaluated" | "not_known" => hosts }. Read as the file ends.
    def gaps = {}

    def file_stem = [ self.class::STEM, ("filtered" if conditions.any?) ].compact.join("-")

    private

    # A batch of a relation in the order of its ids. The block turns its records into rows.
    def by_id(relation, position, size)
      table = relation.klass.arel_table
      relation = relation.where(table[:id].gt(position)) if position
      records = relation.order(table[:id].asc).limit(size + 1).to_a
      page = records.first(size)
      Batch.new(rows: yield(page), after: (page.last.id if records.size > size))
    end

    def params = filters.with_indifferent_access

    # A name as part of a file's name.
    def slug(name, id) = name.to_s.parameterize.first(60).delete_suffix("-").presence || "host-#{id}"
  end
end
