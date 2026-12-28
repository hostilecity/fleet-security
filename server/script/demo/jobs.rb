module FleetDemo
  # Runs the jobs the application queues, in this process and at the demo's time, when drain is called: what a worker would do moments later.
  # Live refreshes are dropped, since no page is open. A job that fails stops the seed instead of being retried.
  class Jobs
    DROPPED = %w[LiveRefreshJob LiveRefreshSweepJob].freeze

    def self.run
      before = ActiveJob::Base.queue_adapter
      ActiveJob::Base.queue_adapter = jobs = new
      yield jobs
    ensure
      ActiveJob::Base.queue_adapter = before
    end

    def initialize = @waiting = []

    def enqueue(job) = (@waiting << job.serialize unless DROPPED.include?(job.class.name))

    # A retry (it runs again after an error, which Ruby still has in $!) or a job for later, which is run with the others.
    def enqueue_at(job, _time)
      raise $! if job.executions.positive? && $! # rubocop:disable Style/SpecialGlobalVars

      enqueue(job)
    end

    def drain
      while (data = @waiting.shift)
        ActiveJob::Base.execute(data)
      end
    end
  end
end
