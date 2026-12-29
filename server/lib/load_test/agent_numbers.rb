module LoadTest
  # What came of the simulated agents' requests in the last minute (FR-S.8, docs/backlog/specs/lt-agents.md). Times are
  # seconds of one clock.
  class AgentNumbers
    WINDOW = 60
    IN_TIME = 2.0  # an answer within these seconds of when its request was due
    SHARE = 0.99   # of the requests must have one
    LATE = 0.5     # a request sent this long after it was due was sent late
    BUSY = 0.8     # of a processor for a whole minute: about what one Ruby process can use

    Request = Data.define(:due, :queued, :began, :ended, :answered) do
      def response = ended - due
    end

    def initialize
      @requests = []
      @used = []
      @lock = Mutex.new
    end

    # due: when it should have been sent. queued: when the agents came to it. began and ended: when it was sent and over.
    def record(**request)
      @lock.synchronize { @requests << Request.new(**request) }
    end

    # Requests due and answered a second, the time within which 95% of the answers came from when they were due, whether
    # the server fell behind, and whether the agents did. Nothing when there was no request, and no time when there was no
    # answer. cpu: the processor time that the agents have used until now, in seconds.
    def figures(now, cpu)
      busy = busy(now, cpu)
      requests = @lock.synchronize { @requests.reject! { |request| request.ended <= now - WINDOW }; @requests.dup }
      return {} if requests.empty?

      @from ||= requests.map(&:due).min
      seconds = (now - @from).clamp(1, WINDOW).to_f
      answered = requests.select(&:answered)
      own = busy >= BUSY && late?(requests)
      {
        requests_due: (requests.size / seconds).round(1), requests_answered: (answered.size / seconds).round(1), **response(answered),
        own_limit: own, behind: !own && answered.count { |request| request.response <= IN_TIME } < requests.size * SHARE
      }
    end

    private

    # The share of one processor that the agents used in the last minute. A server that stalls costs them little: they wait.
    # So late requests are the agents' own doing only when they were busy all the time.
    def busy(now, cpu)
      @used << [ now, cpu ]
      @used.shift while @used.size > 1 && @used[1].first <= now - WINDOW
      since, before = @used.first
      now - since < WINDOW ? 0 : (cpu - before).fdiv(now - since)
    end

    # Whether the agents came late to too many requests. The time that a request then waits for a free slot does not count:
    # slow answers take the slots.
    def late?(requests) = requests.count { |request| request.queued - request.due > LATE } > requests.size * (1 - SHARE)

    def response(answered) = answered.empty? ? {} : { response_ms: (percentile(answered.map(&:response), 0.95) * 1000).round }

    def percentile(values, share) = values.sort[((values.size - 1) * share).round].to_f
  end
end
