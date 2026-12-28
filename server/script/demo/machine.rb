module FleetDemo
  # One host of data/hosts.yml: what its agent would report on any day of the demo. day is always in days ago, so 0 is now.
  class Machine
    AGENT_VERSIONS = %w[1.3.2 1.4.0 1.5.0].freeze
    # Before it was enrolled, a host was installed from an image this much older, with the fixes of that day.
    IMAGE_AGE = 20
    # Packages a process of a service maps, besides its own.
    LOADED = %w[libc6 libssl3t64 zlib1g].freeze
    # Between the online and the offline threshold (3 and 15 minutes), with a minute to spare for the job.
    FLAKY = 12.minutes
    TASK_SERVICES = %w[nginx.service haproxy.service redis-server.service tomcat11.service].freeze

    attr_reader :spec, :index
    attr_accessor :host, :credential_id, :agent_version

    def self.all = YAML.safe_load_file(DATA.join("hosts.yml"), aliases: false).fetch("hosts").each_with_index.map { |spec, i| new(spec, i + 1) }

    def initialize(spec, index)
      @spec = spec
      @index = index
      @agent_version = AGENT_VERSIONS.first
    end

    def name = spec.fetch("name")
    def hostname = "#{name}.example.lan"
    def pending? = spec.fetch("pending", false)
    def enrolled = spec.fetch("enrolled", DAYS)
    def distribution = spec.fetch("os") == "ubuntu" ? :ubuntu : :debian
    def supported? = spec.fetch("os") != "debian-12"
    def agent = spec.fetch("agent", {})
    def silent = agent["silent"]
    def pro? = spec.fetch("pro", false)
    def tags = spec.fetch("tags")
    def attributes = { name: spec.fetch("title"), hostname:, description: spec.fetch("about"), tags: }
    def machine_id = digest("machine #{name}")
    # The id it reports: another host's when it was cloned from it.
    def reported_machine_id(day) = agent["cloned_from"] && day < 9 ? digest("machine #{agent['cloned_from']}") : machine_id

    # Whether anything it reports about its packages, kernel, settings or agent may have changed on the day.
    def changes_on?(day) = upgraded_on?(day) || spec.fetch("reboots").include?(day) || spec.fetch("harden").include?(day) || regressions.key?(day)

    def upgraded_on?(day) = upgrades.include?(day)

    # Its upgrades, in days ago, newest last.
    def upgrades
      @upgrades ||= spec["patch"] ? spec.fetch("from").step(1, -spec.fetch("patch")).to_a : []
    end

    # The day whose fixes it has: its last upgrade's, or its image's.
    def level(day) = upgrades.select { |upgrade| upgrade >= day && upgrade <= enrolled }.min || enrolled + IMAGE_AGE

    # The kernels installed (the newest and the one before, as apt keeps them), oldest first.
    def kernels(day)
      out = ->(at) { Advisories.kernels(distribution).select { |kernel| kernel.day >= at } }
      (out.(level(day)) - out.(enrolled + IMAGE_AGE)).then { |upgraded| [ out.(enrolled + IMAGE_AGE).last, *upgraded ] }.last(2)
    end

    # The one it runs: the newest installed when it was last restarted.
    def running(day) = restarted(day).then { |at| at ? kernels(at).last : Advisories.kernels(distribution).select { |kernel| kernel.day >= enrolled + IMAGE_AGE }.last }

    # Its last restart, in days ago, or nil for none since it was enrolled.
    def restarted(day) = spec.fetch("reboots").select { |reboot| reboot >= day && reboot <= enrolled }.min

    def failing(day)
      steps = Facts::STEPS.each_with_index.reject { |_, i| spec.fetch("harden")[i]&.then { |at| at >= day } }.flat_map(&:first)
      steps | spec.fetch("fails", []) | by_nature | regressions.select { |at, _| at >= day }.values.flatten
    end

    # The rules it fails for what it is: its disk, its packages, its distribution.
    def by_nature
      [ *(Facts::ONE_PARTITION if spec["one_partition"]), *Facts::BY_GROUP.values_at(*spec.fetch("groups")).flatten.compact, *Facts::BY_DISTRIBUTION[distribution] ]
    end

    # Settings that came undone: { day => [rule key] }.
    def regressions = @regressions ||= spec.fetch("undone", {})

    def units = spec.fetch("listens").each_value.map { |text| text.split.first }

    def inventory(day, now:)
      kernel = running(day)
      base = example("inventory.request", distribution == :ubuntu ? "ubuntu-26.04" : "full")
      cores, memory, disk = spec.fetch("size")
      waiting = kernels(day).last != kernel
      base.merge(common(now)).merge(
        "hostname" => hostname, "machine_id" => reported_machine_id(day), "boot_id" => boot_id(day), "kernel_version" => kernel.release, "os" => os(base),
        "cpu_model" => "Demo Virtual CPU", "cpu_cores" => cores, "memory_total_bytes" => memory.gigabytes, "memory_available_bytes" => (memory.gigabytes * share("memory", 35, 80)).to_i,
        "uptime_seconds" => (((restarted(day) || (enrolled + 3)) - day).days + 5.hours).to_i, "disks" => disks(disk),
        "network_interfaces" => [ { "name" => "ens18", "primary" => true, "addresses" => [ "#{ipv4}/24", "2001:db8::#{index.to_s(16)}/64" ] } ],
        **(waiting ? { "reboot_required" => true, "reboot_required_packages" => [ "linux-image-#{kernels(day).last.release}" ] } : {})
      )
    end

    def config(day, now:)
      common(now).merge("manifest_version" => ConfigManifest.current.version,
                        "facts" => Facts.for(distribution, failing: failing(day), units:, pro: pro?, deviates: spec.fetch("deviates", false), now:))
    end

    def packages(day, now:)
      installed = Packages.for(distribution).installed(groups: spec.fetch("groups"), level: level(day), kernels: kernels(day), pro: pro?)
      common(now).merge("manager" => "dpkg", "unsupported_reason" => nil, "packages" => installed, "in_use" => in_use(installed.map { |p| p.fetch("name") }, now))
    end

    # The heartbeat's `tasks` object: what tasks it takes. The office's servers refuse everything but reports.
    def tasks
      types = TaskCatalog.current.types
      { "catalog_version" => TaskCatalog.current.version, "supported" => types, "enabled" => tags.include?("office") ? %w[refresh_reports] : types,
        "allowed_services" => units & TASK_SERVICES, "local_config" => "valid" }
    end

    # The heartbeat's `recovery` object: in recovery mode since then, trying again every hour.
    def recovery(now, since: nil)
      return unless agent["recovering"]

      since ||= now - 25.minutes
      { "entered_at" => since.iso8601(3), "retry_at" => (since + (((now - since) / 1.hour).floor + 1).hours).iso8601(3), "reason" => "the agent stopped 5 times in 10 minutes: its state directory is full" }
    end

    # Whether the running demo sends its heartbeat now, last having sent one at last_seen. A flaky host's come so rarely that it is stale
    # most of the time, and so often that it is never offline.
    def beats?(now, last_seen:) = !pending? && !silent && (!agent["flaky"] || last_seen.nil? || last_seen < now - FLAKY)

    # The packages its upgrade of the day changed.
    def upgraded(day)
      versions = ->(at) { Packages.for(distribution).installed(groups: spec.fetch("groups"), level: at, kernels: kernels(day), pro: pro?).to_h { |package| package.values_at("name", "version") } }
      before = versions.(level(day + 1))
      versions.(level(day)).reject { |name, version| before[name] == version }.keys
    end

    private

    def common(now)
      { "schema_version" => 1, "agent_version" => agent_version, "report_id" => SecureRandom.uuid, "collected_at" => now.utc.iso8601, "warnings" => [] }
    end

    def example(name, file) = JSON.parse(Rails.root.join("../docs/api/examples/v1/#{name}/valid/#{file}.json").read)

    def os(base) = supported? ? base.fetch("os") : { "id" => "debian", "version_id" => "12", "pretty_name" => "Debian GNU/Linux 12 (bookworm)" }

    def digest(text) = Digest::SHA256.hexdigest("fleet demo #{text}")[0, 32]

    def boot_id(day) = digest("boot #{name} #{restarted(day)}").then { |hex| [ hex[0, 8], hex[8, 4], "4#{hex[13, 3]}", "8#{hex[17, 3]}", hex[20, 12] ].join("-") }

    # A share between two percentages that is always the same for this host.
    def share(what, from, to) = (from + (digest("#{what} #{name}").to_i(16) % (to - from + 1))) / 100.0

    def disks(size)
      root = [ size, 40 ].min
      list = [ { "mount" => "/", "filesystem" => "ext4", "size_bytes" => root.gigabytes, "free_bytes" => (root.gigabytes * share("root", 20, 75)).to_i } ]
      list << { "mount" => "/srv", "filesystem" => "xfs", "size_bytes" => (size - root).gigabytes, "free_bytes" => ((size - root).gigabytes * share("srv", 8, 70)).to_i } if size > root
      list
    end

    # Three documentation ranges: the public entry, the servers, and the office with its warehouse.
    def ipv4
      network = if tags.include?("edge") then "203.0.113" else tags.intersect?(%w[office warehouse]) ? "198.51.100" : "192.0.2" end
      "#{network}.#{index + 10}"
    end

    # What listens and what those processes load (FR-2.6), from a scan minutes ago.
    def in_use(names, now)
      listeners = { "openssh-server" => "ssh.service 22/tcp" }.merge(spec.fetch("listens"))
      loaded = listeners.map do |package, text|
        unit, port = text.split
        { "listener" => package, "service" => unit, "class" => "network", "sockets" => [ "0.0.0.0:#{port}" ], "packages" => ([ package, *LOADED ] & names).sort }
      end
      { "listening" => listeners.keys.map { |package| { "package" => package, "class" => "network" } }, "services" => (listeners.keys + %w[cron rsyslog]).uniq.sort,
        "unnamed_listeners" => { "network" => 0, "loopback" => 0 }, "library_scan" => "ran", "libraries" => (LOADED & names).sort.map { |name| { "package" => name, "stale" => false } },
        "loaded_by_listeners" => loaded, "scanned_at" => (now - 7.minutes).utc.iso8601, "complete" => true }
    end
  end
end
