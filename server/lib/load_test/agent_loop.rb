require "json"

module LoadTest
  # Random numbers as the agent makes them (agent/src/retry.rs): the same seed gives the same ones.
  class SplitMix64
    MASK = (1 << 64) - 1

    def initialize(seed) = @state = seed & MASK

    def next_u64
      @state = (@state + 0x9E3779B97F4A7C15) & MASK
      z = @state
      z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
      z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
      z ^ (z >> 31)
    end

    # From 0 to this many seconds, to the millisecond.
    def up_to(seconds) = (next_u64 % ((seconds * 1000).floor + 1)) / 1000.0

    def chance?(share) = next_u64 < share * (1 << 64)
  end

  # One loop of one simulated host's agent (FR-S.8, docs/backlog/specs/lt-herd.md): its heartbeats, its polls for tasks, or its
  # reports of one kind. When it sends next is what the real agent would do, by its own code: agent/src/report/*.rs,
  # agent/src/tasks/poller.rs and agent/src/retry.rs. Times are seconds of one clock.
  class AgentLoop
    KINDS = %w[heartbeat poll inventory config packages].freeze
    REPORTS = %w[inventory config packages].freeze
    # How long the first of each kind waits after a restart, at the most.
    SPLAYS = { "heartbeat" => 0, "poll" => 60, "inventory" => 60, "config" => 600, "packages" => 600 }.freeze
    SHORTER = 0.1 # an interval is shorter by up to this share
    BASE = 5
    CAP = 300
    POLLER_LOOKS = 5
    FLOOR = 1
    LONG = 1800
    LONG_STATUSES = [ 401, 403, 426 ].freeze
    WAIT_AT_MOST = 900 # however long the server asks for

    attr_reader :kind, :number, :due, :generation
    attr_accessor :etag

    # together: every agent starts now, as after a power cut. Otherwise they have run for long, each since a time of its own.
    # changes: the share of its reports that have something new in them.
    def initialize(kind:, number:, seed:, interval:, now:, together:, changes: 0)
      @kind = kind
      @number = number
      @random = SplitMix64.new(SplitMix64.new(seed ^ ((number * KINDS.size) + KINDS.index(kind))).next_u64)
      @interval = interval
      @changes = changes
      @failures = 0
      @generation = 0
      @due = now + @random.up_to(together ? splay : interval)
    end

    # Whether the next one is a report that was not taken, sent again as it was.
    def waiting?(now) = @pending && now - @built_at < @interval

    def report? = REPORTS.include?(kind)

    # The report to send: the one still waiting, unless it is an interval old, or a new one from the block.
    def report(now)
      return @pending if waiting?(now)

      @generation += 1 if @changes.positive? && @random.chance?(@changes)
      @built_at = now
      @pending = yield
    end

    # The server's answer, or that there was none, when it was over and when this turn began: works out when this loop sends
    # next. The poller counts from its beginning, however long the answer took.
    def over(answer, now, began: now)
      over = now
      now = began if kind == "poll"
      if answer.success?
        @failures = 0
        @pending = nil
        @due = now + @interval - @random.up_to(@interval * SHORTER)
      else
        @failures += 1
        wait = wait(answer)
        @due = [ now + wait, over + [ wait, POLLER_LOOKS ].min ].max # the poller sleeps before it looks again
      end
    end

    private

    # At most the interval in the agent's own configuration. For polls that is 5 minutes unless somebody changed it on the host:
    # a shorter one here is the server's, which the agent does not keep over a restart.
    def splay = kind == "poll" ? SPLAYS.fetch(kind) : [ SPLAYS.fetch(kind), @interval ].min

    # As the agent's Backoff: at random up to 5, 10, 20 seconds and so on, to 5 minutes. Longer when the server says so.
    def wait(answer)
      return LONG - @random.up_to(LONG / 10) if LONG_STATUSES.include?(answer.status)

      backoff = [ BASE * (2**[ @failures - 1, 31 ].min), CAP ].min
      backoff -= @random.up_to(backoff - FLOOR)
      asked = asked_to_wait(answer) or return backoff

      [ asked + @random.up_to((asked / 10.0).clamp(1, 60)), backoff ].max
    end

    # Only the server's own limits count, and only reports wait when it sheds load.
    def asked_to_wait(answer)
      seconds = Integer(answer.headers["retry-after"].to_s, 10, exception: false)
      return unless seconds&.>=(0) && (answer.status == 429 || (answer.status == 503 && report?))

      [ seconds, WAIT_AT_MOST ].min if code(answer) == (answer.status == 429 ? "rate_limited" : "overloaded")
    end

    def code(answer)
      JSON.parse(answer.body).dig("error", "code")
    rescue JSON::ParserError, TypeError, NoMethodError
      nil
    end
  end
end
