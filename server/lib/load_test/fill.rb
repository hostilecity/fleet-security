require_relative "paths"
require Rails.root.join("lib/fleet_simulator").to_s
require Rails.root.join("script/benchmark/fleet_benchmark").to_s

module LoadTest
  # Fills a load test's own database with simulated hosts (FR-S.8, docs/backlog/specs/lt-fill.md). bin/load-test-fill runs it in
  # the load test's container. It refuses every other database.
  #
  # The hosts are written in batches of about a second, each its own transaction and sized from the speed of the one before.
  # After each comes a pause at least as long, and four times as long while the real server is slow to answer.
  class Fill < HostCopies
    BATCH_SECONDS = 1.0
    SLOW_ANSWER_MS = 500
    ROUNDS = %i[inventory_snapshots config_snapshots package_snapshots status_events receipts audit_entries].freeze
    # Realistic: the benchmark's history and about 4,450 findings on every host. Light: one round of history, and findings on
    # the first 100 hosts. Half of the hosts run Ubuntu, a tenth of those with Pro.
    DATA = {
      "realistic" => ->(hosts) { { package_hosts: hosts, task_hosts: hosts, advisories_per_source: 5 } },
      "light" => ->(_hosts) { { package_hosts: 100, task_hosts: 0, **ROUNDS.index_with(1) } }
    }.freeze

    def initialize(hosts:, data:)
      super(hosts:, ubuntu_share: 50, pro_share: 10, queued_tasks: 0, **DATA.fetch(data).call(hosts))
    end

    def call
      refuse_any_other_database!
      done(0)
      Operator.create!(google_uid: "viewer", email: "viewer@example.com", name: "Viewer") # who looks at the simulated fleet (LoadTest::ReadOnly)
      phase("template hosts") { template }
      phase("#{@o[:hosts]} hosts") { batches }
      phase("the end") { leave_no_work; make_safe }
    end

    private

    # Asked of the servers themselves, for both databases it writes to.
    def refuse_any_other_database!
      folders = [ ApplicationRecord, SolidQueue::Record ].map { |record| record.connection.select_value("SHOW data_directory") }
      return if ENV["LOAD_TEST_COPY"] == "1" && folders.uniq == [ Paths::POSTGRES ]

      raise "a load test's fill writes only to the load test's own PostgreSQL in #{Paths::POSTGRES}, not to #{folders.uniq.join(' and ')}"
    end

    def batches
      write { @mine = "h.id IN (#{template_ids})" } # the templates' own history
      from = size = 1
      while from <= @o[:hosts]
        to = [ from + size - 1, @o[:hosts] ].min
        took = write { hosts(from, to) { |ids| @mine = ids.empty? ? "false" : "h.id BETWEEN #{ids.min} AND #{ids.max}" } }
        done(to)
        from = to + 1
        size = (size * BATCH_SECONDS / took).floor.clamp(1, size * 2)
      end
    end

    # One batch, and the pause after it. The block writes its hosts and says which they are.
    def write
      started = FleetBenchmark.clock
      ApplicationRecord.transaction do
        yield
        @batch_size = @conn.select_value("SELECT count(*) FROM hosts h WHERE #{mine}")
        current_state
        packages
        history
        tasks_and_audit
      end
      took = FleetBenchmark.clock - started
      sleep(answer_ms > SLOW_ANSWER_MS ? took * 4 : took)
      took
    end

    # The jobs and evaluation runs its own imports and reports queued would run in the middle of a test.
    def leave_no_work
      EvaluationRun.where(finished_at: nil).update_all(state: "finished", finished_at: Time.current)
      HostJobRequest.delete_all
      SolidQueue::Job.delete_all
      HostLiveness.where(host_id: @templates.values).update_all(liveness_status: "offline", last_seen_at: 1.hour.ago)
      run_sql("ANALYZE")
    end

    # PostgreSQL filled without its usual safety, for speed. From here on it writes as the real one does.
    def make_safe
      %w[fsync full_page_writes synchronous_commit].each { |setting| run_sql("ALTER SYSTEM SET #{setting} = on") }
      run_sql("SELECT pg_reload_conf()")
      run_sql("CHECKPOINT")
      system("sync", "--file-system", Paths::POSTGRES, exception: true)
    end

    def done(hosts) = File.write(Paths::PROGRESS, hosts.to_s)

    def answer_ms = File.read(Paths::ANSWER).to_i

    def log(message) = puts("[load test] #{message}")
  end
end
