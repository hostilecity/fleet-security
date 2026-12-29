module LoadTest
  # What came of the simulated agents' requests in the last minute (FR-S.8, docs/backlog/specs/lt-herd.md). Times are seconds
  # of one clock.
  #
  # All agents are one process, which can use one processor. So their requests take turns at it (#turn), and the time that a
  # request waits for its turns and has them is theirs, like the time until they came to it. The rest is the server's. Neither can hide
  # behind the other: a server that is slow or stalls keeps nobody from a turn, and agents that are short of time have long
  # waits for one. When the whole process stood still, which nothing but a missing tick tells, that time is theirs too.
  class AgentNumbers
    WINDOW = 60
    IN_TIME = 2.0  # what the server may take for an answer
    SHARE = 0.99   # of the requests must have one within that time
    PAUSE = 0.5    # without a tick for longer, the process stood still
    LATE = 0.5     # the agents were late with a request that lost more than this through them

    # agents: the seconds lost through them. counted: up to when. waits: since when it waits for a turn or has it, if it does.
    Request = Struct.new(:due, :agents, :counted, :turned, :waits, :ended, :answered) do
      def response(now = ended) = (ended || now) - due

      def lost(now) = agents + (waits ? now - waits : 0)

      def server(now) = response(now) - lost(now)
    end

    def initialize(clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @clock = clock
      @requests = []
      @lock = Mutex.new
      @processor = Mutex.new
    end

    # The agents start now.
    def begin!(now) = @began = now

    # Called ten times a second for as long as the process runs.
    def tick(now) = @lock.synchronize { @seen ||= now; notice_pause(now) }

    # The agents come to a request that was due then. over: it ended, with success or not.
    def begun(due, now)
      @lock.synchronize do
        notice_pause(now)
        Request.new(due:, agents: now - due, counted: now).tap { |request| @requests << request }
      end
    end

    def over(request, now, answered)
      @lock.synchronize do
        notice_pause(now)
        request.ended = now
        request.answered = answered
        request.agents += now - request.counted if answered && request.turned # its last piece was done already
        note_late(request, now)
      end
    end

    # The agents only begin with it now, and nothing but they kept it waiting.
    def late(request, now)
      @lock.synchronize { request.agents, request.counted = request.agents + now - request.counted, now }
    end

    # Does a piece of a request's work once it is its turn. No piece waits for the server. ready: for how many seconds it could
    # have been done already, which is the agents' time too, as far as it is not counted yet.
    def turn(request, ready: -> { 0 })
      came = @clock.call
      @lock.synchronize { request.agents += [ ready.call, came - request.counted ].min.clamp(0..) } unless request.ended
      @lock.synchronize { request.waits = @clock.call.tap { |now| notice_pause(now) } }
      @processor.synchronize { yield }
    ensure
      @lock.synchronize do
        request.counted, request.turned = @clock.call, true
        request.agents, request.waits = request.lost(request.counted), nil
      end
    end

    # A second: the requests due and those answered; the time within which 95% of the answers came from when they were due;
    # whether the server fell behind, and whether the agents did. And in seconds since they started: now, and the end of the
    # last request that was not answered within 2 seconds of when it was due. One that still waits counts once it is too
    # late for it. Nothing when there was no request, and no time when there was no answer.
    def figures(now)
      @lock.synchronize do
        notice_pause(now)
        @requests.reject! { |request| request.ended && request.ended <= now - WINDOW }
        requests = @requests.reject { |request| request.ended.nil? && request.response(now) <= IN_TIME }
        requests.each { |request| note_late(request, now) unless request.ended }
        requests.empty? ? {} : numbers(requests, now)
      end
    end

    private

    # The requests that were open all that time lost it through the agents. One that waits for a turn counts it already.
    def notice_pause(now)
      return unless @seen

      paused = now - @seen
      @requests.reject { |request| request.ended || request.waits }.each { |request| request.agents, request.counted = request.agents + paused, now } if paused > PAUSE
      @seen = now
    end

    def numbers(requests, now)
      seconds = (now - @began).clamp(1, WINDOW).to_f
      answered = requests.select(&:answered)
      allowed = requests.size * (1 - SHARE)
      {
        requests_due: (requests.size / seconds).round(1), requests_answered: (answered.size / seconds).round(1),
        **(answered.empty? ? {} : { response_ms: (percentile(answered.map(&:response), 0.95) * 1000).round }),
        own_limit: requests.count { |request| request.lost(now) > LATE } > allowed,
        behind: requests.count { |request| request.server(now) > IN_TIME || (request.ended && !request.answered) } > allowed,
        agents_seconds: (now - @began).floor, **(@late_at ? { late_seconds: (@late_at - @began).ceil } : {})
      }
    end

    def note_late(request, now)
      @late_at = [ @late_at, now ].compact.max if request.response(now) > IN_TIME || (request.ended && !request.answered)
    end

    def percentile(values, share) = values.sort[((values.size - 1) * share).round].to_f
  end
end
