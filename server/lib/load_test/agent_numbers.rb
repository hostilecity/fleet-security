module LoadTest
  # What came of the simulated agents' requests in the last minute (FR-S.8, docs/backlog/specs/lt-agents.md). Times are
  # seconds of one clock.
  class AgentNumbers
    WINDOW = 60
    IN_TIME = 2.0  # an answer within these seconds of when its request was due
    SHARE = 0.99   # of the requests must have one
    LATE = 0.5     # a request sent this long after it was due was sent late
    QUICK = 0.5    # an answer within this long of being sent is no reason for that

    Request = Data.define(:due, :queued, :began, :ended, :answered) do
      def response = ended - due
    end

    def initialize
      @requests = []
      @lock = Mutex.new
    end

    # due: when it should have been sent. queued: when the agents came to it. began and ended: when it was sent and over.
    def record(**request)
      @lock.synchronize { @requests << Request.new(**request) }
    end

    # Requests due and answered a second, the time within which 95% of the answers came from when they were due, whether
    # the server fell behind, and whether the agents did. Nothing when there was no request.
    def figures(now)
      requests = @lock.synchronize { @requests.reject! { |request| request.ended <= now - WINDOW }; @requests.dup }
      return {} if requests.empty?

      @from ||= requests.map(&:due).min
      seconds = (now - @from).clamp(1, WINDOW).to_f
      answered = requests.select(&:answered)
      own = own_limit?(requests)
      {
        requests_due: (requests.size / seconds).round(1), requests_answered: (answered.size / seconds).round(1), response_ms: (percentile(answered.map(&:response), 0.95) * 1000).round,
        own_limit: own, behind: !own && answered.count { |request| request.response <= IN_TIME } < requests.size * SHARE
      }
    end

    private

    # Requests went out late, and not because the answers before them were slow: the agents had too few processors to come
    # to them in time, or every slot was taken while the answers were quick.
    def own_limit?(requests)
      allowed = requests.size * (1 - SHARE)
      return true if requests.count { |request| request.queued - request.due > LATE } > allowed

      requests.count { |request| request.began - request.due > LATE } > allowed && percentile(requests.map { |request| request.ended - request.began }, 0.95) <= QUICK
    end

    def percentile(values, share) = values.sort[((values.size - 1) * share).round].to_f
  end
end
