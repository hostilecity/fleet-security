# How old the data behind the fleet's findings is, in one list (UX-OVERVIEW #541, FR-6.2): the overview's Data section, its
# notes, and the line at the foot of the navigation. Each source as its own Freshness module dates it:
#
# - the advisories of each distribution an active host runs (Advisories::Freshness), or of every one on an empty fleet;
# - that distribution's own triage (DebianTriage::Freshness), which decides some of its findings;
# - CISA's list and FIRST's scores (Signals::Freshness).
#
# A source that was never imported, or is turned off with old data or none, is never current: not known is not up to date.
#
# Four statements. The overview reads it on each view. Every other page shows the summary in the navigation from a copy each
# process keeps for a minute (cached), so it adds no statement to them.
class DataFreshness
  # at: the last import that made it current, nil when never. on: whether this server refreshes it by itself.
  # day: the date of the scores (EPSS), which is what their age is.
  Source = Data.define(:kind, :key, :at, :stale, :on, :day) do
    def initialize(day: nil, **) = super
    def never? = at.nil?
    def current? = !stale && !never?
    # Whole days since the data was current, by its own date when it has one.
    def age_in_days(now = Time.current) = day ? (now.utc.to_date - day).to_i : ((now - at) / 1.day).floor
  end

  class << self
    def read(now: Time.current)
      active = HostComplianceSummary.where(enrollment_state: "active").distinct.pluck(:distribution)
      advisories = Advisories::Freshness.statuses(now:, refused: false)
      used = advisories.select { |status| active.include?(status.ecosystem) }.presence || advisories
      trackers = DebianTriage::Freshness.statuses(now:)
      new(advisories: used, trackers: used.filter_map { |status| DebianTriage::Freshness.for_profile(trackers, status.ecosystem) }.uniq, signals: Signals::Freshness.statuses(now:))
    end

    # The copy the navigation shows. nil when it cannot be read: the line is then left out, never shown as current.
    def cached
      @mutex.synchronize { return @copy if @copy && clock < @copy_expires }
      keep(read)
    rescue ActiveRecord::ActiveRecordError => e
      Rails.logger.error("[data_freshness] unavailable: #{e.class}")
      nil
    end

    def keep(freshness)
      @mutex.synchronize do
        @copy_expires = clock + Rails.configuration.x.data_freshness.kept.to_f
        @copy = freshness
      end
    end

    def forget = @mutex.synchronize { @copy = nil }

    private

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
  @mutex = Mutex.new

  attr_reader :sources, :signals

  def initialize(advisories:, trackers:, signals:)
    @signals = signals
    @sources = [
      *advisories.map { |s| Source.new(kind: :advisories, key: s.ecosystem, at: s.updated_at, stale: s.stale, on: Advisories::Feeds.for(Ecosystems.feed(s.ecosystem)).configured?) },
      *trackers.map { |s| Source.new(kind: :triage, key: s.tracker, at: s.updated_at, stale: s.stale, on: DebianTriage::Trackers.url(s.tracker).present?) },
      *signals.map { |s| Source.new(kind: s.signal.to_sym, key: s.signal, at: s.updated_at, stale: s.stale, on: s.configured, day: s.score_date) }
    ]
  end

  def of(kind) = sources.select { |source| source.kind == kind }
  def signal(name) = signals.find { |status| status.signal == name }

  # Those that are not current, in the list's order.
  def behind = sources.reject(&:current?)
  def current? = behind.empty?
end
