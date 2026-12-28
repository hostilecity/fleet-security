require "rails_helper"
require Rails.root.join("script/demo/fleet_demo").to_s

# bin/demo's seed (UX-DEMO #546, FR-6.3), run for real at a small size: 12 days instead of 64, and one host for each thing to show.
RSpec.describe FleetDemo do
  let(:names) do
    %w[bastion-01 ldap-01 shop-web-01 vpn-01 monitor-01 shop-worker-01 shop-app-01 shop-app-02 shop-search-01 shop-cache-01 payments-01 warehouse-01 warehouse-02
       shop-queue-01 backup-01 dns-01 shop-db-01 shop-web-03 staging-web-01 staging-app-01 ci-01 ci-02 legacy-crm-01 print-01 www-01 shop-web-04]
  end

  def seed(directory) = FleetDemo::Seed.new(days: 12, names:, out: StringIO.new, directory: Pathname(directory)).call

  it "shows every bucket and tier, tasks, a rollout, decisions and history, made by the application's own jobs" do
    Dir.mktmpdir { |directory| seed(directory) }

    expect(Host.in_fleet.count).to eq(names.size)
    expect(VulnerabilityFinding.active.distinct.pluck(:bucket)).to match_array(VulnerabilityTriage::BUCKETS.values)
    expect(HostComplianceSummary.where(enrollment_state: "active").distinct.pluck(:exposure_tier)).to match_array([ nil, 0, 1, 2, 3, 4 ])
    expect(Host.joins(:liveness).group(:liveness_status).count.keys).to match_array(%w[online stale offline])
    expect(HostVulnerabilityEvaluation.distinct.pluck(:ecosystem)).to include("Debian:13", "Ubuntu:26.04:LTS", "Ubuntu:26.04:LTS+pro")

    days = VulnerabilityDailyTotal.order(:day).pluck(:day)
    expect(days.size).to be >= 11 # in the first minute of a day, yesterday has none yet
    expect(days).to eq((days.first..days.last).to_a) # no gap
    expect(ComplianceDailyTotal.distinct.order(:day).pluck(:day)).to eq(days)
    expect(VulnerabilityFinding.where(state: "resolved").where(resolved_at: ..1.day.ago)).to exist
    expect(CisResultChange.where(occurred_at: ..2.days.ago)).to exist
    expect(AuditEntry.where(occurred_at: ..10.days.ago)).to exist

    expect(Task.distinct.pluck(:state)).to include("queued", "claimed", "running", "succeeded", "timed_out", "refused", "cancelled")
    # Every result came from the host's agent, but the operator's cancel; and what runs has only just started.
    expect(Task.where(state: %w[succeeded failed timed_out refused])).to all(be_agent_result)
    expect(Task.find_by!(state: "running").started_at).to be > 15.minutes.ago
    # A host that says it was upgraded reports the new packages.
    Task.where(state: "succeeded", task_type: "apply_package_updates").each do |task|
      expect(PackageSnapshot.where(host_id: task.host_id, received_at: task.finished_at..(task.finished_at + 2.hours))).to exist, task.host.name
    end
    # The rollout waits for a host that is offline.
    expect(Rollout.sole).to have_attributes(state: "running", current_stage: 1)
    expect(RolloutHost.where(state: "pending").sole.host).to have_attributes(hostname: "warehouse-02.example.lan", liveness_status: "offline")
    expect(FindingDecision.active.sole.host.name).to eq("Warehouse gateway, hall A") # the others are older than this short demo
    expect(KevEntry.count).to be > FleetDemo::Advisories::OTHER_KEV
    expect(EpssScore.count).to be_positive
    expect(HostJobRequest.count).to eq(0)

    exceptions = CisException.order(:id).to_a # those older than this short demo are not made
    expect(exceptions.count(&:in_force?)).to be >= 4
    expect(exceptions.count(&:suspended?)).to eq(1)
    expect(exceptions.select(&:due?).map { |exception| exception.cis_rule.key }).to include("nfs-server-not-in-use", "cups-not-in-use")
    expect(HostComplianceSummary.sum(:cis_excepted_low) + HostComplianceSummary.sum(:cis_excepted_medium)).to be_positive
    expect(AlertRule.count).to eq(3)
    expect(AlertDelivery.distinct.pluck(:state)).to match_array(%w[delivered failed pending])
    expect(AlertDelivery.where(state: "pending").sole.next_attempt_at).to be > Time.current
    expect(AlertDestination.pluck(:address)).to all(end_with(".example.lan:443"))
    expect(CisRuleCounts.differences).to eq({})
    expect(AuditEntry.where(occurred_at: Time.current..)).not_to exist
    expect(ApplicationRecord.connection.select_value("SHOW search_path")).to eq("public")
  end

  it "names only example hosts, addresses, people and advisories" do
    machines = FleetDemo::Machine.all
    expect(machines.size).to eq(40)
    expect(machines.map(&:name).uniq.size).to eq(40)
    addresses = machines.reject(&:pending?).flat_map { |machine| machine.inventory(0, now: Time.current).fetch("network_interfaces").flat_map { |nic| nic.fetch("addresses") } }
    expect(addresses.uniq.size).to eq(addresses.size)
    expect(addresses.map { |address| IPAddr.new(address.split("/").first) }).to all(satisfy { |ip| ApiContract::DOC_RANGES.any? { |range| range.include?(ip) } })
    expect(machines.map(&:hostname)).to all(match(ApiContract::FAKE_DOMAIN))
    expect(FleetDemo::Operators::LIST.values.map(&:last)).to all(end_with("@example.com"))
    expect(FleetDemo::Advisories.all.map(&:cve)).to all(match(/\ACVE-2026-99\d{5}\z/))
    expect(FleetDemo::Advisories.osv(0, at: ->(day) { day.days.ago }).values.flatten.pluck("details").uniq).to eq([ FleetDemo::Advisories::NOTE ])
  end

  it "sends what the agent API accepts, the same on every run" do
    now = Time.utc(2026, 12, 27, 12)
    reports = lambda do
      FleetDemo::Machine.all.reject(&:pending?).map do |machine|
        { "inventory" => machine.inventory(3, now:), "config" => machine.config(3, now:), "packages" => machine.packages(3, now:) }
      end
    end
    first = reports.call
    first.each { |host| host.each { |type, report| expect(ApiContract.schemer("#{type}.request", "v1").validate(report).map { |error| error["error"] }).to eq([]), type } }
    without_ids = ->(all) { all.map { |host| host.transform_values { |report| report.except("report_id") } } }
    expect(without_ids.call(reports.call)).to eq(without_ids.call(first))
  end

  it "fails the rules a host cannot meet for what it is, as a stock server does" do
    values = lambda do |name, *facts|
      machine = FleetDemo::Machine.all.find { |one| one.name == name }
      machine.config(0, now: Time.current).fetch("facts").values_at(*facts).pluck("value")
    end
    expect(values.("ci-01", "sysctl.net.ipv4.ip_forward", "kernel_module.squashfs")).to eq([ 1, "built_in" ])
    expect(values.("vpn-01", "sysctl.net.ipv4.ip_forward", "mount.var.nodev")).to eq([ 1, "not_mounted" ])
    expect(values.("payments-01", "sysctl.net.ipv4.ip_forward", "mount.var.nodev", "kernel_module.squashfs")).to match([ 0, "set", satisfy { |value| value != "not_blocked" } ])
  end

  it "names rules, packages and hosts that exist" do
    rules = FleetDemo::Facts::RULES.values.flat_map { |file| YAML.safe_load_file(Rails.root.join(file)).fetch("rules").map { |rule| rule.fetch("key").delete_prefix(FleetDemo::Facts::PREFIX) } }
    named = FleetDemo::Machine.all.flat_map { |machine| machine.spec.fetch("fails", []) + machine.spec.fetch("undone", {}).values.flatten }
    by_nature = [ FleetDemo::Facts::ONE_PARTITION, FleetDemo::Facts::BY_GROUP.values, FleetDemo::Facts::BY_DISTRIBUTION.values ].flatten
    expect((FleetDemo::Facts::STEPS.flatten | named | by_nature) - rules).to eq([])

    FleetDemo::Advisories.all.each { |entry| entry.distributions.each { |distribution| expect(FleetDemo::Packages.for(distribution).source?(entry.source)).to be(true), entry.cve } }
    FleetDemo::Machine.all.reject(&:pending?).each do |machine|
      installed = FleetDemo::Packages.for(machine.distribution).names(machine.spec.fetch("groups"))
      expect(machine.spec.fetch("listens").keys - installed).to eq([]), machine.name
    end
  end

  it "refuses production, and any database but a demo's" do
    expect { described_class.guard!(env: "production", database: "cmdb_demo") }.to raise_error(FleetDemo::Refused, /never runs in production/)
    expect { described_class.guard!(env: "staging", database: "cmdb_demo") }.to raise_error(FleetDemo::Refused)
    expect { described_class.guard!(env: "development", database: "cmdb_development") }.to raise_error(FleetDemo::Refused, /not a demo database/)
    expect { described_class.guard!(env: "development", database: "cmdb_democracy") }.to raise_error(FleetDemo::Refused)
    expect { described_class.guard!(env: "development", database: "cmdb_demo_2") }.not_to raise_error
  end

  it "never adds to a database that has hosts" do
    create(:host)
    expect { FleetDemo::Seed.new(days: 1, names: [], out: StringIO.new).call }.to raise_error(FleetDemo::Refused, /already has hosts/)
  end
end
