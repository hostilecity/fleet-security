module FleetDemo
  # Fills an empty demo database: a line of events, each at its own time from DAYS days ago to now, run in order with the clock at that time.
  # The hosts report through the recorders the agent API uses, and the imports, matching, evaluation, triage and daily totals are the
  # application's own jobs, so every count and every chart agrees with the findings behind it.
  #
  # The same on every run, but for the random ids (reports, credentials) and the times, which follow the day it is run.
  # days and names make a smaller one, for the spec.
  class Seed
    attr_reader :directory, :machines, :days

    def initialize(days: DAYS, names: nil, out: $stdout, directory: FleetDemo::DIRECTORY)
      @days = days
      @machines = Machine.all.select { |machine| names.nil? || names.include?(machine.name) }
      raise ArgumentError, "a host is silent for longer than the demo" if @machines.any? { |machine| machine.silent.to_f >= days }
      @out = out
      @directory = directory
      @events = []
      @sent = {}
      @beats = Hash.new { |hash, machine| hash[machine] = Time.at(0) }
    end

    def call
      FleetDemo.guard!
      raise Refused, "this database already has hosts; bin/demo starts from an empty one" if Host.exists?

      @now = Time.current.floor
      Partitions.ensure!(from: @now - (@days + 3).days)
      ApplicationRecord.connection.execute("SET synchronous_commit TO off") # thousands of small commits, none worth a wait for the disk
      Clock.run do |clock|
        Jobs.run do |jobs|
          @jobs = jobs
          plan
          run(clock)
        end
      end
      finish
    end

    # Puts a block at a time of a day (in days ago), unless the demo is shorter than that or the time has not come yet.
    def on(day, time, &block)
      at = day_time(day, time)
      @events << [ at, @events.size, block ] if day <= @days + 1 && at < @now
    end

    # Puts a block so long before now.
    def ago(duration, &block) = @events << [ @now - duration, @events.size, block ]

    # Runs the block so long after the event it is in, for what takes a while. The clock is then back at the event.
    def later(duration)
      before = Time.current
      @clock.go(before + duration)
      yield
    ensure
      @clock.go(before)
    end

    def op(key) = @operators.fetch(key)
    def machine(name) = @machines.find { |machine| machine.name == name }

    # A heartbeat of the machine now. process: its `process` object.
    def beat(machine, process: nil)
      now = Time.current
      @beats[machine] = now
      Host.transaction do
        Liveness.record_heartbeat!(host_id: machine.host.id, credential_id: machine.credential_id, agent_version: machine.agent_version, agent_schema_version: 1, agent_time: now,
                                   task_capabilities: machine.tasks, recovery: (machine.recovery(now) if now > @now - 1.hour), units: { "recovery" => true }, process:)
      end
    end

    # Sends what changed since the machine's last reports; all of it with every: true.
    def report(machine, day, every: false)
      now = Time.current
      AgentCredential.where(id: machine.credential_id).update_all(last_used_at: now) # as the agent API notes it
      payloads = { inventory: machine.inventory(day, now:), config: machine.config(day, now:), packages: machine.packages(day, now:) }
      payloads.each do |kind, payload|
        content = payload.except("report_id", "collected_at", "uptime_seconds", "in_use").hash
        next if @sent[[ machine, kind ]] == content && !every

        @sent[[ machine, kind ]] = content
        recorder, parser = { inventory: [ InventoryRecorder, AgentApi::InventoryReport ], config: [ ConfigRecorder, AgentApi::ConfigReport ],
                             packages: [ PackageRecorder, AgentApi::PackageReport ] }.fetch(kind)
        Host.transaction { recorder.record!(host_id: machine.host.id, credential_id: machine.credential_id, report: parser.new(payload)) }
      end
    end

    # Whether it is silent by now.
    def asleep?(machine) = !machine.silent.nil? && Time.current > silence(machine)

    private

    def day_time(day, time)
      date = @now.utc.to_date - day
      Time.utc(date.year, date.month, date.day, *time.split(":").map(&:to_i))
    end

    def run(clock)
      @clock = clock
      steps = @events.sort_by { |at, order, _| [ at, order ] }
      steps.each_with_index do |(at, _, block), i|
        clock.go(at)
        block.call
        @jobs.drain
        alerts
        @out.print("\r#{(i + 1) * 100 / steps.size}% of #{@days} days") if @out.respond_to?(:tty?) && @out.tty?
      end
      clock.back
    end

    # What the event told: grouped as the application does, minutes later, and answered here. Nothing is sent: the receivers do not exist.
    def alerts
      return if Time.current + 10.minutes > @now || !AlertEvent.waiting.exists?

      later(6.minutes) do
        ::Alerts::Dispatch.run!
        AlertDelivery.where(state: "pending").order(:id).each { |delivery| answer(delivery) }
      end
    end

    # The receiver takes each message at the first try, but for the first of all, which it refused until the server gave up, and the last, which it
    # has refused so far (Operations#exceptions ends an exception an hour before now): that one is due again within the hour.
    def answer(delivery)
      attempts, state = if Time.current > @now - 1.hour then [ 4, "pending" ]
      elsif AlertDelivery.one? then [ ::Alerts::Deliver::TRIES, "failed" ]
      else [ 1, "delivered" ]
      end
      at = Time.current + ::Alerts::Deliver::RETRY_AFTER.take(attempts - 1).sum(0.seconds)
      arrived = state == "delivered"
      delivery.update!(state:, attempts:, last_attempt_at: at, delivered_at: (at + 0.2 + delivery.id % 5 * 0.1 if arrived), response_code: arrived ? 200 : 503, error: ("HTTP 503" unless arrived),
                       next_attempt_at: (at + ::Alerts::Deliver::RETRY_AFTER.fetch(attempts - 1) if state == "pending"))
      delivery.alert_destination.update_columns(last_attempt_at: at)
    end

    def plan
      on(@days + 1, "07:00") { start }
      imports
      hosts
      nights
      outages
      Operations.new(self).schedule
      last_day
    end

    def start
      @operators = Operators.create!
      Setting.create!(key: "set_up.existing_server", value: true) # a company that has long set its server up
      Facts::RULES.each_value { |file| CisRules::Import.call(Rails.root.join(file).read, actor: Audit::SYSTEM, source: "rules_import") }
    end

    # The advisory data on the first day, on every day it changed, and two hours ago.
    def imports
      on(@days + 1, "08:10") { import(@days + 1) }
      Advisories.days.select { |day| day.between?(1, @days) }.each { |day| on(day, "08:10") { import(day) } }
      ago(2.hours) { import(0) }
    end

    def import(day)
      at = ->(other) { other.zero? ? Time.current : day_time(other, "06:00") }
      Advisories.osv(day, at:).each do |feed, records|
        entries = records.map { |record| ::Advisories::Reader::Entry.new(location: "#{record['id']}.json", bytes: JSON.generate(record), problem: nil) }
        ::Advisories::Import.new(origin: "file", source: Advisories::SOURCE, feed:, full: true).call(entries)
      end
      with_files(day, at) do |kev, epss, tracker|
        Signals::KevImport.new(origin: "file", source: Advisories::SOURCE).call(Signals::KevReader.new(kev).read)
        Signals::EpssImport.new(origin: "file", source: Advisories::SOURCE).call(Signals::EpssReader.new(epss))
        next if @machines.none?(&:host) # triage is kept only for the releases hosts report

        DebianTriage::Import.new(origin: "file", source: Advisories::SOURCE).call(DebianTriage::Reader.new(tracker))
        UbuntuTriage::Import.new(origin: "file", source: Advisories::SOURCE).call(Advisories.ubuntu_vex(day))
      end
    end

    def with_files(day, at)
      Dir.mktmpdir("fleet-demo-") do |dir|
        texts = { "kev.json" => Advisories.kev(day, at:), "epss.csv" => Advisories.epss(day, at:), "tracker.json" => JSON.generate(Advisories.debian_tracker(day)) }
        yield(texts.map { |name, text| File.join(dir, name).tap { |path| File.write(path, text) } })
      end
    end

    def hosts
      @machines.each do |machine|
        day = [ machine.pending? ? 1 : machine.enrolled, @days ].min
        on(day, format("09:%02d", machine.index)) { enroll(machine) }
        next if machine.pending?

        (0...day).select { |other| other >= (machine.silent || 0) && other >= 1 && machine.changes_on?(other) }.each { |other| on(other, format("14:%02d", machine.index)) { report(machine, other) } }
      end
      on(@days, "10:30") { import(@days) } # the first hosts report their releases now
    end

    def enroll(machine)
      machine.host = Host.register!(machine.attributes, actor: op(machine.tags.include?("office") ? :office : :platform))
      token = Enrollment::IssueToken.call(host: machine.host, actor: op(:platform))
      return if machine.pending?

      machine.agent_version = "1.4.0" if machine.enrolled < 31
      redemption = Enrollment::Redeem.new(token:, machine_id: machine.machine_id, agent_version: machine.agent_version, schema_version: 1)
      redemption.call
      machine.host = redemption.host.reload
      machine.credential_id = machine.host.agent_credentials.active.sole.id
      beat(machine)
      report(machine, [ machine.enrolled, @days ].min)
    end

    # What runs every night: the day's totals, and decisions past their last day. And each afternoon's re-triage, and the reports in which
    # nothing changed: a report with the same content only moves these times (InventoryRecorder, ConfigRecorder, PackageRecorder).
    def nights
      (@days - 1).downto(0) do |day| # from the first night with hosts
        on(day, "00:01") do
          VulnerabilityDailyTotalsJob.perform_now
          ComplianceDailyTotalsJob.perform_now
          FindingDecisionExpiryJob.perform_now
          CisExceptionExpiryJob.perform_now
        end
        on(day, "15:37") { TriageDailyJob.perform_now }
        on(day, "17:00") do
          ids = @machines.select { |machine| machine.host && !machine.pending? && !asleep?(machine) }.map { |machine| machine.host.id }
          [ HostInventory, HostConfig, HostPackageSet ].each { |model| model.where(host_id: ids).update_all(collected_at: Time.current, received_at: Time.current) }
        end
      end
    end

    # Three times the network of some hosts was down for half an hour.
    def outages
      { 44 => %w[warehouse-01 warehouse-02], 23 => %w[shop-worker-01 shop-worker-02 shop-search-01], 11 => %w[warehouse-01 warehouse-02 print-01 files-01] }.each do |day, names|
        on(day, "18:00") { pulse }
        on(day, "18:20") { pulse(except: names) }
        on(day, "18:32") { pulse }
      end
    end

    # A heartbeat of every enrolled host that is not silent by now, then the server's look at who is.
    def pulse(except: [])
      @machines.each { |machine| beat(machine) if machine.host && !machine.pending? && !except.include?(machine.name) && !asleep?(machine) }
      Liveness.evaluate!
    end

    def silence(machine) = @now - (machine.silent * 1.day)

    def last_day
      @machines.reject(&:pending?).each do |machine|
        if machine.silent
          @events << [ silence(machine) - 5.minutes, @events.size, -> { report(machine, machine.silent.floor, every: true) } ]
          @events << [ silence(machine), @events.size, -> { pulse } ]
          @events << [ silence(machine) + 20.minutes, @events.size, -> { pulse } ]
        else
          ago((machine.agent["recovering"] ? 40 : (machine.index % 13) + 2).minutes) { report(machine, 0, every: true) }
        end
        restarts(machine, machine.agent["restarts"]) if machine.agent["restarts"]
      end
      ago(90.seconds) { VulnerabilityQuickWinsJob.perform_now }
      ago(9.minutes) { flaky.each { |machine| beat(machine) } }
      ago(5.seconds) { pulse(except: flaky.map(&:name)) }
    end

    def flaky = @machines.select { |machine| machine.host && machine.agent["flaky"] }

    # An agent killed at its memory limit again and again since yesterday.
    def restarts(machine, count)
      (0..count).each do |n|
        ago((20 - (n * 3)).hours) do
          stop = { "result" => "oom-kill", "exit_code" => "killed", "exit_status" => 9, "stopped_at" => (Time.current - 6.seconds).iso8601(3) } if n.positive?
          beat(machine, process: { "started_at" => (Time.current - 2.seconds).iso8601(3), "restarts" => n, "last_stop" => stop }.compact)
        end
      end
    end

    # After the clock is back: what the seed's own speed left behind, and planner statistics for tables that were empty a minute ago.
    def finish
      PendingRefresh.delete_all
      @directory.join("second-factor").tap { |path| path.dirname.mkpath }.write(Operators.enrol_second_factor!, perm: 0o600)
      CisRuleCountsFoldJob.perform_now
      ApplicationRecord.connection.execute("ANALYZE") unless ApplicationRecord.connection.transaction_open?
      self
    end
  end
end
