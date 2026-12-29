require_relative "paths"
require_relative "setup_progress"
require Rails.root.join("lib/fleet_simulator").to_s
require Rails.root.join("script/benchmark/fleet_benchmark").to_s
require_relative "exploitation"
require_relative "reports"

module LoadTest
  # Fills a load test's own database with simulated hosts (FR-S.8, docs/backlog/specs/lt-fill.md). bin/load-test-fill runs it in
  # the load test's container. It refuses every other database.
  #
  # The hosts are written in batches of about a second, each its own transaction and sized from the speed of the one before.
  # After each comes a pause: a quarter as long while the real server answers fast, as long when it does not, and four times
  # as long while it is slow. What it did
  # so far is in a file for the supervisor (LoadTest::SetupProgress), written anew after every step.
  class Fill < HostCopies
    CYCLE = 200 # with half of the hosts on Ubuntu and a tenth of those with Pro, the distributions repeat after as many
    BATCH_SECONDS = 1.0
    BATCH_HOSTS = 5 # at least: each batch costs as much as about one host more, which a slow server would pay for every host
    FAST_ANSWER_MS = 100 # up to this the real server has room
    SLOW_ANSWER_MS = 500 # over this it has none
    LOOK_SECONDS = 0.5   # how often a pause looks again at how fast it answers
    STATISTICS = [ 50, 200, 1_000, 5_000 ].freeze # after about so many hosts PostgreSQL looks at its tables anew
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
      @progress = { hosts: 0, of: @o[:hosts], batches: 0, writing: 0.0, pausing: 0.0, pausing_slow: 0.0 }
      step
      viewer = Operator.create!(google_uid: "viewer", email: "viewer@example.com", name: "Viewer") # who looks at the simulated fleet (LoadTest::ReadOnly)
      settings_of_the_real_server(viewer)
      phase("template hosts") { @progress[:templates] = seconds { template } }
      phase("#{@o[:hosts]} hosts") { without_foreign_keys("vulnerability_findings") { batches } }
      phase("the end") { %i[leave_no_work bodies make_safe].each { |work| send(work); step } }
    end

    private

    # Asked of the servers themselves, for both databases it writes to.
    def refuse_any_other_database!
      folders = [ ApplicationRecord, SolidQueue::Record ].map { |record| record.connection.select_value("SHOW data_directory") }
      return if ENV["LOAD_TEST_COPY"] == "1" && folders.uniq == [ Paths::POSTGRES ]

      raise "a load test's fill writes only to the load test's own PostgreSQL in #{Paths::POSTGRES}, not to #{folders.uniq.join(' and ')}"
    end

    def batches
      write { batch { @mine = "h.id IN (#{template_ids})" } } # the templates' own history
      from = 1
      size = BATCH_HOSTS
      statistics = STATISTICS.dup
      while from <= @o[:hosts]
        to = [ from + size - 1, @o[:hosts] ].min
        took = write { batch { hosts(from, to) { |ids| @mine = ids.empty? ? "false" : "h.id BETWEEN #{ids.min} AND #{ids.max}" } } }
        @progress[:hosts] = to
        step
        write { run_sql("ANALYZE") } if statistics.reject! { |hosts| hosts <= to }
        from = to + 1
        size = [ [ (size * BATCH_SECONDS / took).floor, size * 2 ].min, BATCH_HOSTS ].max
      end
    end

    # A host has 4,450 findings, and for each the database would look up the host and the advisory again, a quarter of all the
    # work. They are copies of rows that were checked. The keys come back before anything else uses the database, and that
    # checks every row once. Every other trigger stays.
    def without_foreign_keys(table)
      keys = @conn.select_rows("SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE contype = 'f' AND conrelid = #{q(table)}::regclass ORDER BY conname")
      run_sql("ALTER TABLE #{table} #{keys.map { |name, _| "DROP CONSTRAINT #{name}" }.join(', ')}")
      yield
      run_sql("ALTER TABLE #{table} #{keys.map { |name, definition| "ADD CONSTRAINT #{name} #{definition}" }.join(', ')}")
      step
    end

    # A template takes many seconds on a slow server.
    def template_host(...) = super.tap { step }

    # When a host counts as online, and what the server asks of agents.
    def settings_of_the_real_server(actor)
      server = JSON.parse(ENV.fetch("LOAD_TEST_SERVER"))
      online, stale = server.fetch("liveness_seconds").values_at("online", "stale").map { |seconds| seconds / 60 }
      Setting.update_liveness_thresholds!(online_minutes: online, stale_minutes: stale, actor:)
      Setting.update_agent_intervals!(actor:, **server.fetch("agent_intervals").symbolize_keys)
    end

    # What the simulated agents send (LoadTest::Agents), which run without Rails: a body of each kind for each distribution,
    # which distribution each host has, by its number and then over again, and how the names and credentials are made.
    def bodies
      kinds = { heartbeat: ->(_) { payloads.heartbeat(1) }, poll: ->(_) { payloads.task_poll } }
      kinds.merge!(%i[inventory config packages].index_with { |kind| ->(distribution) { payloads.public_send(kind, 1, distribution:) } })
      kinds[:no_packages] = ->(distribution) { payloads.packages(1, distribution:, listed: false) }
      bodies = kinds.transform_values { |body| FleetSimulator::Phase2::DISTRIBUTIONS.index_with(&body) }
      File.write(Paths::BODIES, JSON.generate(bodies:, **Reports.changes, package_hosts: @o[:package_hosts], distributions: (1..CYCLE).map { |number| payloads.distribution(number) }, hostname: "#{@o[:name]}-%07d.example.lan",
                                              machine: "fleet-benchmark %d", credential: "fb_%010d.benchmark-secret-%010d-0123456789abcdef"))
    end

    # One piece of the work, and the pause after it.
    def write(&work)
      took = seconds { ApplicationRecord.transaction(&work) }
      @progress[:batches] += 1
      @progress[:writing] += took
      pause(took)
      took
    end

    # The pause after a batch that took so long. It gets longer when the real server slows down meanwhile.
    def pause(took)
      paused = 0.0
      while (left = (took * pause_share) - paused) > 0.001
        slow = answer_ms > SLOW_ANSWER_MS
        part = [ left, LOOK_SECONDS ].min
        sleep(part)
        paused += part
        @progress[:pausing] += part
        @progress[:pausing_slow] += part if slow
      end
    end

    def pause_share
      if answer_ms > SLOW_ANSWER_MS then 4
      elsif answer_ms > FAST_ANSWER_MS then 1
      else 0.25
      end
    end

    # One batch. The block writes its hosts and says which they are.
    def batch
      yield
      @batch_size = @conn.select_value("SELECT count(*) FROM hosts h WHERE #{mine}")
      current_state
      packages
      history
      results
      as_reported
      tasks_and_audit
    end

    def seconds
      started = FleetBenchmark.clock
      yield
      FleetBenchmark.clock - started
    end

    def payloads = @payloads ||= Reports.new(shares, @o[:name])

    # What a real server has from its feeds. The advisories are all there are, so they count as a full import.
    def more_data
      Exploitation.import!(@o[:advisories_per_source]) if @o[:advisories_per_source].positive?
      AdvisoryImport.update_all(full: true)
      step
    end

    # The copied hosts' stored reports as their own agents send them, so that those change nothing: each host's own name and
    # machine, the package list's own digest, and what a heartbeat tells.
    def as_reported
      ids = Host.where("name LIKE ?", "#{@o[:name]}-%").where(id: HostInventory.select(:host_id)).where.not(id: @templates.values)
                .where(mine.gsub("h.id", "hosts.id")).pluck(:id, :name)
      return if ids.empty?

      rows = ids.map do |id, name|
        report = AgentApi::InventoryReport.new(payloads.inventory(name.delete_prefix("#{@o[:name]}-").to_i))
        "(#{id}, #{q("#{name}.example.lan")}, #{q(report.machine_id)}, #{q(report.stable_hash)})"
      end
      run_sql(<<~SQL)
        UPDATE host_inventories i SET stable_hash = v.stable_hash, stable = i.stable || jsonb_build_object('hostname', v.hostname, 'machine_id', v.machine_id)
        FROM (VALUES #{rows.join(', ')}) v(host_id, hostname, machine_id, stable_hash) WHERE i.host_id = v.host_id
      SQL
      run_sql("UPDATE agent_credentials c SET machine_id = i.stable ->> 'machine_id' FROM host_inventories i JOIN hosts h ON h.id = i.host_id WHERE c.host_id = h.id AND #{copied}")
      run_sql(<<~SQL)
        UPDATE host_package_sets p SET content_hash = CASE WHEN #{number} <= #{@o[:package_hosts]} THEN t.content_hash ELSE #{q(no_packages)} END
        FROM hosts h JOIN host_package_sets t ON t.host_id = #{template_of(number)} WHERE p.host_id = h.id AND #{copied}
      SQL
      used = HostApplicability.column_names - %w[id host_id]
      copy("host_applicability", "host_id", used.join(", "), columns: used.join(", "), where: "AND #{number} <= #{@o[:package_hosts]}")
      run_sql(<<~SQL)
        UPDATE hosts h SET agent_recovery_coverage = t.agent_recovery_coverage, agent_process_started_at = t.agent_process_started_at, agent_restarts = t.agent_restarts
        FROM hosts t WHERE t.id = #{template_of(number)} AND #{copied}
      SQL
    end

    # The digest of an empty package list, which the hosts without packages report.
    def no_packages = @no_packages ||= AgentApi::PackageReport.new(payloads.packages(1, listed: false)).content_hash

    # The jobs and evaluation runs its own imports and reports queued would run in the middle of a test.
    def leave_no_work
      EvaluationRun.where(finished_at: nil).update_all(state: "finished", finished_at: Time.current)
      HostJobRequest.delete_all
      TriageSignalChange.delete_all # the templates were judged by them already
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

    # It gets on: the supervisor ends a set-up without a step for long.
    def step = SetupProgress.write(@progress)

    def answer_ms = File.read(Paths::ANSWER).to_i

    def log(message) = puts("[load test] #{message}")
  end
end
