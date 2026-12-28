module FleetDemo
  # What the operators of the demo did, through the services the dashboard calls: finding decisions, tasks, agent rollouts, a rule, credentials.
  # Seed calls schedule once, before its events run; `seed.on` puts a block at a time of a day, in days ago.
  class Operations
    def initialize(seed)
      @seed = seed
    end

    def schedule
      settings
      decisions
      tasks
      rollouts
      today
    end

    private

    attr_reader :seed

    delegate :on, :ago, :op, :machine, :beat, to: :seed

    def settings
      on(62, "10:05") { TaskSettings.add_service!(service: "nginx.service", tag: "web", actor: op(:lead)) }
      on(62, "10:07") { TaskSettings.add_service!(service: "haproxy.service", tag: "edge", actor: op(:lead)) }
      on(40, "11:30") { TaskSettings.add_service!(service: "tomcat11.service", tag: nil, actor: op(:platform)) }
      on(62, "10:15") { Setting.set_liveness_thresholds!(online: 3, stale: 15, actor: op(:lead)) if Setting.respond_to?(:set_liveness_thresholds!) }
      on(60, "13:20") { ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:read hosts:reenroll], expiry: "never", actor: op(:lead)) }
      on(58, "09:40") { @old = ServiceCredentials.create!(name: "Inventory script", scopes: %w[hosts:read], expiry: "90d", actor: op(:office)).record }
      on(26, "09:10") { ServiceCredentials.revoke!(@old, actor: op(:office)) }
      on(24, "15:02") { CisRule.with_write_lock { CisRule.where("key LIKE '%ssh-tcp-forwarding-off'").order(:id).each { |rule| rule.disable!(actor: op(:platform)) } } }
      on(12, "16:20") { machine("shop-web-03")&.host&.edit!({ notes: "Keep until the winter sale is over, then ask the shop team." }, actor: op(:platform)) }
    end

    def decisions
      decide(41, "11:12", n: 21, kind: "control", hosts: %w[shop-worker-01 shop-worker-02], days: 60, by: :platform,
                 reason: "Pictures are resized in a container that has no network and is started afresh for each one.")
      decide(37, "14:40", n: 28, kind: "accepted", hosts: %w[shop-queue-01], days: 60, by: :platform,
                 reason: "The management page is reachable from the bastion only. We upgrade as soon as Debian has a fix.")
      decide(27, "10:22", n: 34, kind: "control", hosts: %w[mail-01], days: 29, by: :lead,
                 reason: "The content filter checks a message again after it was split, so a second one does not get past it.")
      decide(20, "09:30", n: 38, kind: "accepted", hosts: %w[print-01], days: 60, by: :office, reason: "Only our own staff can print here, from the office network.")
      decide(14, "13:15", n: 44, kind: "control", hosts: %w[warehouse-01], days: 45, by: :platform, reason: "The broker's port is open to the scanners' network only.")
      on(9, "15:45") do
        decision = FindingDecision.active.joins(:advisory).find_by(advisories: { advisory_id: advisory_id(38) })
        FindingDecisions.end!(decision, operator: op(:lead)) if decision
      end
    end

    def decide(day, time, n:, kind:, hosts:, days:, by:, reason:)
      on(day, time) do
        chosen = hosts.filter_map { |name| machine(name)&.host }
        next if chosen.empty?

        ids = chosen.map(&:id)
        outcome = FindingDecisions.record!(operator: op(by), host: chosen.first, advisory: Advisory.find_by!(advisory_id: advisory_id(n)), stepped_up: :fresh, today: Date.current,
                                           params: { kind:, reason:, expires_on: (Date.current + days).iso8601, host_ids: ids, confirmed_ids: ids })
        raise "decision #{n}: #{outcome.errors}" unless outcome.saved?
      end
    end

    # Debian's record of an entry when it has one, else Ubuntu's.
    def advisory_id(n)
      entry = Advisories.all.find { |other| other.n == n }
      entry.id(entry.distributions.first)
    end

    def tasks
      batch(20, "10:00", "refresh_reports", %w[shop-db-01 shop-db-02 files-01 mail-01 ldap-01], by: :lead) { |task| succeed(task, "inventory sent\nconfiguration sent\npackages sent\n") }
      batch(13, "14:30", "restart_service", %w[shop-web-01 shop-web-02 shop-web-03], by: :platform, parameters: { "service" => "nginx.service" }) do |task, i|
        next succeed(task, "nginx.service restarted\n") unless i == 2

        finish(task, :fail!, reason: "nonzero_exit", exit_status: 1, output: "Job for nginx.service failed because the control process exited with error code.\n" \
                                                                            "nginx: [emerg] host not found in upstream \"shop-app-03\" in /etc/nginx/conf.d/shop.conf:12\n")
      end
      batch(8, "09:05", "apply_package_updates", %w[staging-web-01 staging-app-01 monitor-01], by: :platform) do |task, i|
        next finish(task, :time_out!, after: 61, output: "Reading package lists...\nSetting up docker.io...\n", output_truncated: true) if i == 2

        succeed(task, "Reading package lists...\nThe following packages will be upgraded:\n  curl libcurl4t64 openssl libssl3t64\n4 upgraded, 0 newly installed, 0 to remove.\n")
      end
      batch(7, "11:00", "refresh_reports", %w[campaign-01 www-01], by: :office) { |task, i| i.zero? ? succeed(task, "inventory sent\nconfiguration sent\npackages sent\n") : nil }
      on(6, "11:05") { Task.where(state: "queued").where(expires_at: ..Time.current).find_each { |task| task.expire!(actor: Audit::SYSTEM) } }
      batch(2, "16:10", "apply_package_updates", %w[vpn-01 shop-queue-01 backup-01], by: :lead) do |task, i|
        case i
        when 0 then task.refuse!(actor: task.host, reason: "not_enabled_locally")
        when 1 then succeed(task, "Reading package lists...\n2 upgraded, 0 newly installed, 0 to remove.\nA restart is needed to finish.\n")
        else task.cancel!(actor: op(:lead))
        end
      end
    end

    # Creates a batch and gives each task, with its place in the batch, to the block, which ends it or leaves it waiting.
    def batch(day, time, type, names, by:, parameters: {}, &)
      on(day, time) { create(type, names, by:, parameters:).each_with_index(&) }
    end

    def create(type, names, by:, parameters: {})
      ids = names.filter_map { |name| machine(name)&.host&.id }
      return [] if ids.empty?

      request = { "type" => type, "parameters" => parameters, "target" => { "host_ids" => ids } }
      request["confirm_host_count"] = ids.size if ids.size > TaskBatches::CONFIRM_ABOVE
      TaskBatches.create!(request, operator: op(by)).tasks
    end

    def succeed(task, output) = finish(task, :succeed!, exit_status: 0, output:)

    # Runs a task to its end: claimed at once, started, and ended after `after` minutes.
    def finish(task, event, after: 1, **result)
      at = Time.current
      claim(task)
      start(task, at: at + 4.seconds)
      task.public_send(event, actor: event == :time_out! ? Audit::SYSTEM : task.host, now: at + after.minutes, agent_finished_at: at + after.minutes, **result)
    end

    # The lease outlasts any demo, so the server's own jobs leave a task that is claimed or running as it is.
    def claim(task) = task.claim!(actor: task.host, lease_expires_at: 30.days.from_now)
    def start(task, at: Time.current) = task.start!(actor: task.host, lease_expires_at: 30.days.from_now, agent_started_at: at, now: at)

    def rollouts
      on(31, "10:00") { @release = Release.new(directory: seed.directory) }
      on(31, "10:02") { @release.import!("1.4.0", operator: op(:platform)) }
      # Started on a morning, confirmed host by host, and complete the same day.
      on(31, "10:10") { @rollout = start_rollout("1.4.0") }
      [ "10:20", "11:00", "11:10", "11:50", "12:00", "12:40" ].each { |time| on(31, time) { move(@rollout) } }
      on(1, "09:30") { @release.import!("1.5.0", operator: op(:platform)) }
      on(1, "09:40") { @rollout = start_rollout("1.5.0") }
      # The second one waits: a host of its stage has not taken the update yet.
      [ "09:50", "10:30", "10:45" ].each { |time| on(1, time) { move(@rollout, waiting: 1) } }
    end

    def start_rollout(version)
      canaries = %w[staging-web-01 staging-app-01].filter_map { |name| machine(name)&.host&.id }
      return if canaries.empty?

      Rollouts.start!(release: AgentRelease.find_by!(version:), actor: op(:platform), canary_host_ids: canaries, stage_percents: [ 25, 100 ])
    end

    # Every host of the open stage takes the update and confirms it, then the server looks whether the stage may move on. waiting: how many
    # hosts of a stage after the canaries do not: the quiet ones first.
    def move(rollout, waiting: 0)
      return unless rollout

      members = rollout.reload.rollout_hosts.where(stage: rollout.current_stage, state: "pending").map { |member| seed.machines.find { |m| m.host&.id == member.host_id } }
      members = members.sort_by { |m| m.quiet? || m.agent["restarts"] ? 0 : 1 }.drop(waiting) if waiting.positive? && rollout.current_stage.positive?
      RolloutHost.where(rollout_id: rollout.id).update_all(offer_at: Time.current)
      members.each { |machine| update_agent(machine, rollout) }
      Rollouts.advance_confirmed_stages!
    end

    def update_agent(machine, rollout)
      version = rollout.agent_release.version
      Host.transaction { Rollouts.directive_for(host_id: machine.host.id, agent_version: machine.agent_version) } or return
      machine.agent_version = version
      beat(machine)
      Host.transaction do
        Rollouts.record_result!(host_id: machine.host.id, credential_id: machine.credential_id,
                                payload: { "agent_version" => version, "report_id" => SecureRandom.uuid, "rollout_id" => rollout.id, "version" => version, "outcome" => "succeeded",
                                           "occurred_at" => Time.current.iso8601 })
      end
    end

    # The last hours: a batch under way, a credential about to expire, and two installers waiting for approval.
    def today
      ago(40.minutes) do
        waiting, claimed, running, *done = create("refresh_reports", %w[shop-app-01 shop-app-02 shop-search-01 shop-cache-01 payments-01 bastion-01], by: :lead)
        done.each { |task| succeed(task, "inventory sent\nconfiguration sent\npackages sent\n") }
        claim(claimed) if claimed
        next unless waiting && running

        claim(running)
        start(running)
      end
      ago(30.minutes) { ServiceCredentials.create!(name: "Provisioning tool", scopes: %w[hosts:read hosts:preregister], expiry: "90d", actor: op(:platform)).record.update_columns(created_at: 82.days.ago, expires_at: 8.days.from_now) }
      ago(6.minutes) do
        [ [ "shop-web-05", 201 ], [ "scan-lab-01", 202 ] ].each do |name, octet|
          facts = { "hostname" => "#{name}.example.lan", "machine_id" => Digest::SHA256.hexdigest("fleet demo #{name}")[0, 32], "agent_version" => "1.4.0",
                    "os" => { "id" => "debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux 13 (trixie)" } }
          # They would lapse in minutes; the demo keeps them for the day.
          Onboarding::Start.call(facts:, client_ip: "192.0.2.#{octet}").record.update_columns(expires_at: 1.day.from_now)
        end
      end
    end
  end
end
