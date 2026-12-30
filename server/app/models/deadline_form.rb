# Settings: Deadlines as typed (SLA-POLICY #551): the days of every host and those of each tag, as text, with what is wrong with each
# field. Deadlines.set_policy! has the rules; this says them beside the field.
class DeadlineForm
  # What the owner recommends (2026-12-29). Not in the form: whether it starts with them is his to decide, and the approved screen's
  # fields are empty. To fill them in, FIRST = RECOMMENDED; nothing is in force before it is saved either way.
  RECOMMENDED = { "known_exploited" => 7, "critical" => 15, "high" => 30, "medium" => 90 }.freeze
  FIRST = {}.freeze

  attr_reader :days, :tag_days

  def self.of(policy) = policy ? new(policy.days, policy.tag_days) : new(FIRST, {})

  def self.from(params)
    texts = ->(given) { given.respond_to?(:to_unsafe_h) ? given.to_unsafe_h.slice(*DeadlinePolicy::TERMS).transform_values { |text| text.to_s.strip.first(10) } : {} }
    tags = params[:tag_days].respond_to?(:to_unsafe_h) ? params[:tag_days].keys.grep(Host::TAG_FORMAT).first(DeadlinePolicy::MAX_TAGS + 1) : []
    new(texts.(params[:days]), tags.index_with { |tag| texts.(params[:tag_days][tag]) })
  end

  # days: { term => days or text }; tag_days: { tag => the same }.
  def initialize(days, tag_days)
    @days = days
    @tag_days = tag_days
  end

  def tags = tag_days.keys
  # tag: nil for every host.
  def text(term, tag = nil) = (tag ? tag_days.fetch(tag) : days)[term].to_s

  def with_tag(tag) = tags.include?(tag) || !tag.to_s.match?(Host::TAG_FORMAT) ? self : self.class.new(days, tag_days.merge(tag => {}))
  def without_tag(tag) = self.class.new(days, tag_days.except(tag))

  # For Deadlines.set_policy!: the fields that say something, and the tags with one.
  def given_days = days.compact_blank
  def given_tag_days = tag_days.transform_values(&:compact_blank).compact_blank

  # { [term, tag or nil] => what is wrong with it }
  def problems
    @problems ||= [ nil, *tags ].product(DeadlinePolicy::TERMS).to_h { |tag, term| [ [ term, tag ], problem(term, tag) ] }.compact
  end

  private

  def problem(term, tag)
    text = text(term, tag)
    return if text.empty?

    count = whole(text) or return "A whole number from #{DeadlinePolicy::RANGE.min} to #{DeadlinePolicy::RANGE.max}"
    fleet = whole(text(term)) if tag
    "Fewer than #{fleet}, the days of every host" if fleet && count >= fleet
  end

  def whole(text) = Integer(text, 10, exception: false)&.then { |count| count if DeadlinePolicy::RANGE.cover?(count) }
end
