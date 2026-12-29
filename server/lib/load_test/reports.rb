require Rails.root.join("script/benchmark/fleet_benchmark").to_s

module LoadTest
  # What a simulated host reports (FR-S.8, docs/backlog/specs/lt-fill.md): what the newest released agent sends from a
  # server as it is after its installation. The configuration facts are in facts.json: Ubuntu's are those the agent's own
  # readers give for a stock Ubuntu 26.04 (spec/fixtures/cis_rules), Debian's the same with what differs there and, of a stock
  # Debian 13, its kernel and its mounts. So about half of the CIS rules pass, and 8 cannot be read.
  class Reports < FleetBenchmark::Payloads
    AGENT_VERSION = "0.2.1".freeze # raise it with each agent release (docs/releases.md)
    FACTS = JSON.parse(File.read(File.expand_path("facts.json", __dir__))).freeze
    MANIFEST = YAML.load_file(Rails.root.join("config/fact_manifest.yml")).fetch("manifest_version")
    KERNELS = { debian: "6.12.0-bench.0-amd64", ubuntu: "7.0.0-44-generic" }.freeze
    # Of the packages that Phase2 lists: what listens, and what runs as a service.
    IN_USE = { "listening" => [ { "package" => "simpkg-0001", "class" => "network" }, { "package" => "simpkg-0002", "class" => "loopback" } ],
               "services" => Array.new(25) { |i| format("simpkg-%04d", i + 1) }, "unnamed_listeners" => { "network" => 0, "loopback" => 1 },
               "library_scan" => "off", "libraries" => nil, "loaded_by_listeners" => nil, "scanned_at" => nil, "complete" => false }.freeze

    def heartbeat(index)
      ours(super).merge("units" => { "recovery" => true }, "process" => { "started_at" => started_at, "restarts" => 0, "last_stop" => nil })
    end

    def inventory(index, distribution: distribution(index))
      ours(super(index, distribution:)).merge("kernel_version" => KERNELS.fetch(distribution == :debian ? :debian : :ubuntu), "reboot_required" => nil, "reboot_required_packages" => nil,
                                              "kernel_build" => "#1 SMP PREEMPT_DYNAMIC", "memory_available_bytes" => 6_442_450_944)
    end

    def config(index, distribution: distribution(index))
      facts = FACTS.fetch(distribution == :debian ? "debian" : "ubuntu")
      facts = facts.merge(FleetSimulator::Phase2::PRO_FACTS) if distribution == :ubuntu_pro
      ours(super(index, distribution:)).merge("facts" => facts, "manifest_version" => MANIFEST)
    end

    # listed: false is a host of light data without packages.
    def packages(index, distribution: distribution(index), listed: true)
      report = ours(super(index, distribution:)).merge("in_use" => IN_USE)
      listed ? report : report.merge("packages" => [], "in_use" => nil)
    end

    def task_poll = ours(super)

    # What the agents change in these when a host has something new to report (LoadTest::Agents): the next of the simulated
    # security updates, or root's sign-in over SSH turned off, which one of the CIS rules asks for.
    def self.changes
      simulated = FleetSimulator::Phase2
      fixed = Hash.new(simulated::UBUNTU_VERSIONS.fetch(simulated::FIXED_VERSION)).merge(debian: simulated::FIXED_VERSION)
      {
        updates: { step: simulated::UPGRADE_STEP, sources: Array.new(simulated::VULNERABLE_SOURCES) { |i| simulated.source_name(i) }, versions: simulated::DISTRIBUTIONS.index_with { |name| fixed[name] } },
        changed_facts: { "sshd.permitrootlogin" => { "state" => "ok", "value" => "no", "reason" => nil } }
      }
    end

    # The same for every heartbeat: another would be a restart of the agent.
    def started_at = @started_at ||= 1.day.ago.utc.iso8601(3)

    private

    def ours(report) = report.merge("agent_version" => AGENT_VERSION)
  end
end
