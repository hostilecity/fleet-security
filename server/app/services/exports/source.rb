module Exports
  # What a kind of export reads: a page's filters, applied by the page's own query objects, in batches after a position (keyset, so a
  # batch costs the same wherever it is). A file is not one moment, but each batch is (Writer): what a row says of its host belongs
  # together, and says how old it is (Evidence).
  #
  # A source has: columns, their names; batch(position), with position nil for the first; title, in words; file_stem. Its filters are the ones the page would apply, by the names the page gives them.
  class Source
    # rows: one array a row, in the order of columns, of texts, numbers, true or false, times, dates, lists, hashes and nil for what
    # is not known. after: the position of the next batch, nil on the last.
    # host_rows: how many of them, at the end, are of a host and not of the subject.
    Batch = Data.define(:rows, :after, :host_rows) do
      def initialize(host_rows: 0, **) = super
    end

    # The names of the filters it takes from a page. Others are dropped.
    def self.filters = []

    attr_reader :filters

    def initialize(filters = {})
      filters = filters.to_h.stringify_keys.slice(*self.class.filters.map(&:to_s))
      @filters = filters.transform_values { |value| value.to_s.scrub("").delete("\u0000").first(FILTER_MAX) }.compact_blank
    end
    FILTER_MAX = 254

    # What one row is, for the count of them.
    def self.subject = "host"

    # What narrows the file beyond its title, in the page's words.
    def conditions = []

    # Whether a filter cannot be applied, since what it looks at is not known: then there is no file, never an empty one.
    def unknown? = false

    # What is not known of what was asked for, read as the file ends: { code => { "count", "names" (of hosts, the first NAMED) } }. the codes of
    # LAST_KNOWN: hosts of which the file has what was last known. not_evaluated, not_known, left_out, not_triaged, left_out_old, reboot_unknown,
    # deadline_not_known: hosts, and undecided: findings, that belong in it, or may, and are not; no_result: hosts whose checks have no result (ExportsHelper::GAPS).
    def gaps = {}

    LAST_KNOWN = %w[silent report_old no_report].freeze

    # Whether something that belongs in the file is, or may be, missing, so that its name says so. A host that is only as last known has
    # its rows all the same, except among findings, where new ones can be missing (Findings).
    def self.incomplete?(gaps) = gaps.except(*LAST_KNOWN).any?

    # The rows the file will have, judged from its first batch, or nil: for the largest kinds, so that one that would be too
    # large is refused before hours of work.
    def expected_rows(_batch) = nil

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

    NAMED = 3
    # Each a relation of hosts, or left out when it has none.
    def host_gaps(**relations)
      relations.to_h { |code, hosts| [ code.to_s, { "count" => (count = hosts.count), "names" => count.zero? ? [] : hosts.order(:name, :id).limit(NAMED).pluck(:name), "days" => (Evidence.report_max_age.in_days.round if code == :report_old) }.compact ] }
               .reject { |_, gap| gap["count"].zero? }
    end

    # The hosts that are in the file as last known. One that is silent is named for that alone.
    def last_known_gaps(hosts)
      heard = ->(list) { list.where.not(id: Evidence.silent(hosts)) }
      { silent: Evidence.silent(hosts), report_old: heard.(Evidence.report_old(hosts)), no_report: heard.(Evidence.no_report(hosts)) }
    end

    # Those of findings: a host that is not evaluated is named for that alone.
    def evidence_gaps(hosts) = { not_evaluated: Evidence.not_evaluated(hosts), **last_known_gaps(hosts).transform_values { |old| old.where("s.vuln_evaluated") } }

    # The ids of a page's hosts, whatever it selects.
    def ids_of(scope) = scope.except(:select, :includes, :preload).select("hosts.id")

    def never_imported?(signal) = Signals::Freshness.statuses.find { |status| status.signal == signal }.updated_at.nil?

    def params = filters.with_indifferent_access

    # A name as part of a file's name.
    def slug(name, id) = name.to_s.parameterize.first(60).delete_suffix("-").presence || "host-#{id}"
  end
end
