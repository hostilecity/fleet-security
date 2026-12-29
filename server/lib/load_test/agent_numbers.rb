module LoadTest
  # What came of the simulated agents' requests in the last minute (FR-S.8, docs/backlog/specs/lt-agents.md). Times are
  # seconds of one clock.
  #
  # The server is judged from when the agents came to a request, so the wait for a free slot, which slow answers take, counts
  # against it. The agents are judged by how late they came to it, which a slow server never delays.
  class AgentNumbers
    WINDOW = 60
    IN_TIME = 2.0  # an answer within these seconds
    SHARE = 0.99   # of the requests must have one
    LATE = 0.5     # the agents came late to a request that was due for longer

    Request = Struct.new(:due, :queued, :ended, :answered) do
      def response = ended - due

      # Answered in time, or still in time for it.
      def in_time?(now) = ended ? answered && ended - queued <= IN_TIME : now - queued <= IN_TIME
    end

    def initialize
      @requests = []
      @lock = Mutex.new
    end

    # The agents came to a request that was due then. over: it ended, with success or not.
    def queued(due, now) = Request.new(due:, queued: now).tap { |request| @lock.synchronize { @requests << request } }

    def over(request, now, answered)
      @lock.synchronize do
        request.answered = answered
        request.ended = now
      end
    end

    # Requests due and answered a second, the time within which 95% of the answers came from when they were due, whether
    # the server fell behind, and whether the agents did. A request that still waits counts once it is too late for it.
    # Nothing when there was no request, and no time when there was no answer.
    def figures(now)
      requests = @lock.synchronize do
        @requests.reject! { |request| request.ended && request.ended <= now - WINDOW }
        @requests.reject { |request| request.ended.nil? && request.in_time?(now) }.map(&:dup)
      end
      return {} if requests.empty?

      @from ||= requests.map(&:due).min
      seconds = (now - @from).clamp(1, WINDOW).to_f
      answered = requests.select(&:answered)
      allowed = requests.size * (1 - SHARE)
      {
        requests_due: (requests.size / seconds).round(1), requests_answered: (answered.size / seconds).round(1), **response(answered),
        own_limit: requests.count { |request| request.queued - request.due > LATE } > allowed, behind: requests.count { |request| !request.in_time?(now) } > allowed
      }
    end

    private

    def response(answered) = answered.empty? ? {} : { response_ms: (percentile(answered.map(&:response), 0.95) * 1000).round }

    def percentile(values, share) = values.sort[((values.size - 1) * share).round].to_f
  end
end
