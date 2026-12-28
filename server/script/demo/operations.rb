module FleetDemo
  # What the operators of the demo did, through the services the dashboard calls: finding decisions, exceptions, alert rules,
  # tasks, agent rollouts, a rule, credentials.
  # Tasks are answered as an agent answers them (Agent), through AgentTasks.
  # Seed calls schedule once, before its events run; `seed.on` puts a block at a time of a day, in days ago.
  class Operations
    def initialize(seed)
      @seed = seed
    end

    def schedule
      settings
      alerts
      decisions
      exceptions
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
      on(60, "13:20") { ServiceCredentials.create!(name: "VM console", scopes: %w[hosts:read hosts:reenroll], expiry: "never", actor: op(:lead)) }
      on(58, "09:40") { @old = ServiceCredentials.create!(name: "Inventory script", scopes: %w[hosts:read], expiry: "90d", actor: op(:office)).record }
      on(50, "14:05") { ServiceCredentials.create!(name: "Provisioning tool", scopes: %w[hosts:read hosts:preregister], expiry: "90d", actor: op(:platform)) }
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
      decide(11, "13:15", n: 44, kind: "control", hosts: %w[warehouse-01], days: 45, by: :platform, reason: "The broker's port is open to the scanners' network only.")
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

    # Exceptions in every state: in force, near the last day, past it, suspended by a higher severity, and ended.
    def exceptions
      except(30, "10:30", "nginx-not-in-use", tag: "web", days: 365, by: :platform, reason: "These hosts are the web servers. nginx is what they are for.")
      Facts::BY_GROUP.fetch("docker").each_with_index do |rule, i|
        except(29, "11:0#{i}", rule, tag: "build", ubuntu: true, days: 180, by: :platform, reason: "The builds run in Docker, which needs this. The runners are in a network of their own.")
      end
      except(28, "09:20", "samba-not-in-use", host: "files-01", days: 365, by: :office, reason: "The office's shared folders are what this server is for.")
      except(14, "10:15", "ssh-password-login-off", host: "erp-01", ubuntu: true, days: 11, by: :office, reason: "The supplier signs in with a password until the new contract gives them a key.")
      except(11, "15:10", "nfs-server-not-in-use", host: "backup-01", days: 14, by: :platform, reason: "Exports the backup store until the new one is in place.")
      except(10, "13:45", "cups-not-in-use", host: "print-01", days: 365, by: :office, reason: "It is the print server of the office.")
      Facts::FORWARDING.each_with_index { |rule, i| except(9, "16:0#{i}", rule, host: "vpn-01", days: 120, by: :platform, reason: "It passes the staff's traffic on. That is what a VPN server does.") }
      except(8, "09:50", "apache-not-in-use", host: "www-01", days: 60, by: :office, reason: "The blog runs on Apache until it moves to nginx.")
      on(5, "14:20") { end_exception("www-01") }
      on(4, "11:15") { raise_severity("cups-not-in-use", "high") }
      except(3, "10:40", "cups-not-in-use", host: "warehouse-01", days: 90, by: :office, reason: "The label printer hangs on this gateway until it has a network port.")
      ago(50.minutes) { end_exception("warehouse-01") } # its alert is the one that does not arrive (Seed#answer)
    end

    def except(day, time, rule, days:, by:, reason:, tag: nil, host: nil, ubuntu: false)
      on(day, time) do
        target = host ? { host_id: machine(host)&.host&.id } : { tag: }
        next if target.values.none?

        outcome = CisExceptions.record!(rule: CisRule.find_by!(key: "#{Facts::PREFIX if ubuntu}#{rule}"), actor: op(by), params: { **target, reason:, expires_on: (Date.current + days).iso8601 })
        raise "exception to #{rule}: #{outcome.errors}" unless outcome.saved?
      end
    end

    def end_exception(host)
      exception = CisException.current.find_by(host_id: machine(host)&.host&.id || 0)
      CisExceptions.end!(exception, actor: op(:lead)) if exception
    end

    def raise_severity(key, severity)
      CisRule.with_write_lock do
        CisRule.define!(CisRule.find_by!(key:).current_version.definition.with(severity:), actor: op(:platform), source: "dashboard")
      end
    end

    # Two receivers and three rules. Their names do not exist, so a server that tried them would reach nobody.
    def alerts
      on([ 45, seed.days ].min, "13:05") do
        oncall, chat = { "On-call" => "oncall", "Operations chat" => "chat" }.map do |name, host|
          AlertDestination.transaction do # as Alerts::Setup makes one, which first looks up the address
            AlertDestination.create!(name:, url: "https://#{host}.example.lan/hooks/fleet", secret: "fleet_whs_#{SecureRandom.urlsafe_base64(32)}", address: "#{host}.example.lan:443").tap do |made|
              Audit.record(actor: op(:lead), action: Audit::Actions::ALERT_DESTINATION_CREATED, target: made, changes: { "name" => name, "address" => made.address })
            end
          end
        end
        rule = ->(name, destination, kinds, tags: [], min_severity: "low") { ::Alerts::Setup.create_rule!(name:, destination:, kinds:, tags:, min_severity:, actor: op(:lead)) }
        rule.("Exploited or offline in production", oncall, [ ::Alerts::KNOWN_EXPLOITED, ::Alerts::HOST_OFFLINE ], tags: %w[prod], min_severity: "high")
        rule.("Checks that fail again", chat, [ ::Alerts::CIS_FAILED ], min_severity: "medium")
        rule.("The server itself", chat, [ ::Alerts::DATA_STALE, ::Alerts::ROLLOUT_HALTED, ::Alerts::JOB_FAILED ])
      end
    end

    # Debian's record of an entry when it has one, else Ubuntu's.
    def advisory_id(n)
      entry = Advisories.all.find { |other| other.n == n }
      entry.id(entry.distributions.first)
    end

    # Each task by the name of its host, with what its agent answered. A host that says it sent its reports sends them, and one that says it was
    # upgraded is upgraded that day (hosts.yml), so its next package report agrees.
    def tasks
      batch(20, "10:00", "refresh_reports", by: :lead, **%i[shop-db-01 shop-db-02 files-01 mail-01 ldap-01].index_with(:reports))
      batch(13, "14:30", "restart_service", by: :platform, parameters: { "service" => "nginx.service" }, "shop-web-01": :restarted, "shop-web-02": :restarted, "shop-web-03": :not_restarted)
      batch(11, "13:30", "apply_package_updates", by: :platform, "staging-web-01": :upgraded, "staging-app-01": :upgraded, "warehouse-01": :too_slow)
      batch(7, "11:00", "refresh_reports", by: :office, "www-01": :reports, "campaign-01": :waits)
      on(6, "11:05") { TaskExpiryJob.perform_now }
      batch(2, "13:30", "apply_package_updates", by: :lead, "dns-01": :upgraded, "shop-queue-01": :refused, "backup-01": :cancelled)
    end

    def batch(day, time, type, by:, parameters: {}, **answers)
      on(day, time) { create(type, answers, by:, parameters:, day:) }
    end

    # Creates the batch, and has each host's agent answer its task (Answers), or leaves the task waiting.
    def create(type, answers, by:, day:, parameters: {})
      machines = answers.keys.filter_map { |name| machine(name.to_s) }.select(&:host)
      return if machines.empty?

      request = { "type" => type, "parameters" => parameters, "target" => { "host_ids" => machines.map { |machine| machine.host.id } } }
      request["confirm_host_count"] = machines.size if machines.size > TaskBatches::CONFIRM_ABOVE
      tasks = TaskBatches.create!(request, operator: op(by)).tasks.index_by(&:host_id)
      machines.each do |machine|
        answer = answers.fetch(machine.name.to_sym)
        task = tasks.fetch(machine.host.id)
        next TaskCancellation.cancel_task!(task, operator: op(by)) if answer == :cancelled

        Agent.new(seed, machine, task, day).public_send(answer) unless answer == :waits
      end
    end

    def rollouts
      on(31, "10:02") { release.import!("1.4.0", operator: op(:platform)) }
      # Started on a morning, confirmed host by host, and complete the same day.
      on(31, "10:10") { @rollout = start_rollout("1.4.0") }
      [ "10:20", "11:00", "11:10", "11:50", "12:00", "12:40" ].each { |time| on(31, time) { move(@rollout) } }
      # The second one is of today. It waits for a host of its second stage that went silent just before (warehouse-02).
      ago(175.minutes) { release.import!("1.5.0", operator: op(:platform)) }
      ago(170.minutes) { @rollout = start_rollout("1.5.0") }
      [ 160, 125, 115 ].each { |minutes| ago(minutes.minutes) { move(@rollout) } }
    end

    def release = @release ||= Release.new(directory: seed.directory)

    def start_rollout(version)
      canaries = %w[staging-web-01 staging-app-01].filter_map { |name| machine(name)&.host&.id }
      return if canaries.empty?

      Rollouts.start!(release: AgentRelease.find_by!(version:), actor: op(:platform), canary_host_ids: canaries, stage_percents: [ 25, 100 ])
    end

    # Every host of the open stage that is not silent takes the update and confirms it, then the server looks whether the stage may move on.
    def move(rollout)
      return unless rollout

      ids = rollout.reload.rollout_hosts.where(stage: rollout.current_stage, state: "pending").pluck(:host_id)
      RolloutHost.where(rollout_id: rollout.id).update_all(offer_at: Time.current)
      seed.machines.each { |machine| update_agent(machine, rollout) if ids.include?(machine.host&.id) && !seed.asleep?(machine) }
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

    # The last hour: two batches, one of them under way, and two installers waiting for approval.
    def today
      ago(40.minutes) { create("refresh_reports", { "shop-search-01": :reports, "shop-cache-01": :reports, "payments-01": :reports, "bastion-01": :reports }, by: :lead, day: 0) }
      # Upgrades may take an hour, so these are still under way for as long as a visitor looks around.
      ago(4.minutes) { create("apply_package_updates", { "shop-db-01": :running, "shop-web-03": :claimed, "backup-01": :waits }, by: :platform, day: 0) }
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
