# How many days a finding with a fix may stay open (SLA-POLICY #551, FR-6.8, ADR 0051). Written only by Deadlines, one row a
# change and never edited (deadline_policies_guard): the newest row is in force, and one with active false says that there
# are no deadlines. days: { term => days }; a term left out has no deadline. tag_days: { tag => { term => days } }, always
# shorter than the term's own.
class DeadlinePolicy < ApplicationRecord
  TERMS = %w[known_exploited critical high medium low].freeze
  RANGE = (1..365)
  MAX_TAGS = 20
  # An unknown severity counts as medium, as in rule N4 and in a decision's evidence: missing data is never less urgent.
  SEVERITY_TERMS = { "critical" => "critical", "high" => "high", "medium" => "medium", "unknown" => "medium", "low" => "low" }.freeze

  # Which of the policy's terms applies, and the tag it is for (nil: every host's).
  Term = Data.define(:term, :days, :tag)

  belongs_to :created_by, class_name: "Operator", optional: true

  def self.newest = order(id: :desc).first
  # The policy in force, or nil.
  def self.current = newest.then { |policy| policy if policy&.active }

  # { term => Term } on a host with these tags: for each term the shortest of its own days and its tags'.
  def terms_for(tags)
    @terms_for ||= {}
    @terms_for[tags.sort] ||= TERMS.filter_map do |term|
      own = [ (Term.new(term, days[term], nil) if days[term]) ]
      tagged = (tag_days.keys & tags).sort.filter_map { |tag| tag_days.dig(tag, term)&.then { |count| Term.new(term, count, tag) } }
      [ *own, *tagged ].compact.min_by(&:days)&.then { |shortest| [ term, shortest ] }
    end.to_h
  end

  # Whether a known exploited finding has days of its own on some host.
  def exploited_days? = [ days, *tag_days.values ].any? { |own| own.key?("known_exploited") }

  # The Term of a finding: the shorter of its severity's and, when it is known to be exploited, that one's. nil: no deadline.
  # Deadlines::Sync says the same in SQL.
  def term_for(tags:, severity:, known_exploited:)
    terms = terms_for(tags)
    [ (terms["known_exploited"] if known_exploited), terms[SEVERITY_TERMS.fetch(severity)] ].compact.min_by(&:days)
  end
end
