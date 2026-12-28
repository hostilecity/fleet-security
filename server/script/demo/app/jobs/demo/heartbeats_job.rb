module Demo
  # The demo's agents: a heartbeat a minute from every host that is meant to be online (script/demo/recurring.yml), so the fleet stays as it
  # was made while the server runs. They only heartbeat: a task or an update waits for them for good.
  class HeartbeatsJob < ApplicationJob
    queue_as :realtime

    def perform(now: Time.current)
      FleetDemo.guard!
      hosts = Host.active.where(hostname: machines.keys).includes(:agent_credentials)
      hosts.each { |host| beat(host, machines.fetch(host.hostname), now) if machines.fetch(host.hostname).beats_at?(now) }
    end

    private

    def machines = @machines ||= FleetDemo::Machine.all.index_by(&:hostname)

    def beat(host, machine, now)
      Host.transaction do
        Liveness.record_heartbeat!(host_id: host.id, credential_id: host.agent_credentials.find(&:active?).id, agent_version: host.agent_version, agent_schema_version: 1,
                                   agent_time: now, task_capabilities: machine.tasks, units: { "recovery" => true },
                                   recovery: machine.recovery(now, since: host.agent_recovery_entered_at))
      end
    end
  end
end
