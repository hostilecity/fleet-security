module FleetDemo
  # A demo host's configuration facts. They start from two files the test suite keeps: the facts of a stock Ubuntu 26.04 server, and the
  # passing and failing value of every CIS-aligned rule. So a host passes every rule except the ones it is told to fail.
  module Facts
    STOCK = "spec/fixtures/cis_rules/ubuntu-26.04-stock-facts.json".freeze
    VALUES = { debian: "spec/fixtures/cis_rules/debian-13.yml", ubuntu: "spec/fixtures/cis_rules/ubuntu-26.04.yml" }.freeze
    RULES = { debian: "config/rules/debian-13.yml", ubuntu: "config/rules/ubuntu-26.04.yml" }.freeze
    PREFIX = "ubuntu-2604-".freeze
    # What each step of hardening (hosts.yml) makes pass. Until then these rules fail.
    # The network's settings come with the third, kernel modules and scratch directories with the last.
    STEPS = [
      %w[ssh-root-login-off ssh-password-login-off ssh-max-auth-tries ssh-login-grace-time ssh-x11-forwarding-off ssh-tcp-forwarding-off ssh-banner
         ssh-client-alive-interval sshd-config-access firewall-enabled],
      %w[password-max-age password-min-age password-min-length password-digit-credit password-upper-credit password-lower-credit password-other-credit
         password-complexity password-repeats inactive-account-lock],
      %w[crontab-access cron-hourly-access cron-daily-access cron-weekly-access cron-monthly-access cron-d-access grub-config-access default-umask
         ptrace-restricted kernel-pointers-hidden send-redirects-off-all-interfaces send-redirects-off-new-interfaces redirects-refused-all-interfaces redirects-refused-new-interfaces
         gateway-redirects-refused-all-interfaces gateway-redirects-refused-new-interfaces source-check-strict-all-interfaces source-check-strict-new-interfaces
         martians-logged-all-interfaces martians-logged-new-interfaces ipv6-redirects-refused-all-interfaces ipv6-redirects-refused-new-interfaces
         ipv6-router-advertisements-ignored-all-interfaces ipv6-router-advertisements-ignored-new-interfaces],
      %w[auditd-running ssh-log-level suid-core-dumps-off cramfs-off freevxfs-off hfs-off hfsplus-off jffs2-off udf-off overlay-off squashfs-off usb-storage-off dccp-off tipc-off rds-off
         sctp-off tmp-noexec dev-shm-noexec]
    ].freeze
    # What a host fails whatever was hardened, for what it is.
    ONE_PARTITION = %w[home-partition home-nodev home-nosuid var-partition var-nodev var-nosuid var-tmp-partition var-tmp-nodev var-tmp-nosuid var-tmp-noexec
                       var-log-partition var-log-nodev var-log-nosuid var-log-noexec var-log-audit-partition var-log-audit-nodev var-log-audit-nosuid var-log-audit-noexec].freeze
    FORWARDING = %w[ip-forwarding-off ip-forwarding-off-all-interfaces ip-forwarding-off-new-interfaces].freeze
    BY_GROUP = { "docker" => [ *FORWARDING, "overlay-off" ], "vpn" => FORWARDING }.freeze # package groups
    BY_DISTRIBUTION = { ubuntu: %w[squashfs-off] }.freeze # built into Ubuntu's kernel
    KERNEL_AND_MOUNTS = /\A(sysctl|kernel_module|mount)\./
    SOURCES = {
      debian: [ "deb.debian.org trixie main non-free-firmware", "deb.debian.org trixie-updates main non-free-firmware", "security.debian.org trixie-security main non-free-firmware" ],
      ubuntu: [ "archive.ubuntu.com resolute main restricted universe", "archive.ubuntu.com resolute-updates main restricted universe", "security.ubuntu.com resolute-security main restricted universe" ]
    }.freeze
    PRO_SOURCES = [ "esm.ubuntu.com resolute-apps-security main", "esm.ubuntu.com resolute-infra-security main" ].freeze
    SERVICES = %w[apparmor.service chrony.service cron.service dbus.service fleet-agent.service rsyslog.service ssh.service systemd-journald.service unattended-upgrades.service].freeze
    ACCOUNTS = [ "root:0:/root:/bin/bash", "daemon:1:/usr/sbin:/usr/sbin/nologin", "www-data:33:/var/www:/usr/sbin/nologin", "sshd:101:/run/sshd:/usr/sbin/nologin",
                 "ops:1000:/home/ops:/bin/bash", "deploy:1001:/srv/deploy:/bin/bash" ].freeze

    module_function

    # failing: rule keys without the distribution's prefix. units: the services of its role. pro, deviates: as in hosts.yml.
    def for(distribution, failing:, units:, pro: false, deviates: false, now:)
      facts = stock.merge(rule_facts(distribution, failing))
      value = ->(key, given) { facts[key] = { "state" => "ok", "value" => given, "reason" => nil } }
      value.("apt.sources", SOURCES.fetch(distribution) + (pro ? PRO_SOURCES : []) + (deviates ? [ "ppa.example.lan resolute main" ] : []))
      value.("services.running", (SERVICES + units).sort)
      value.("services.enabled", (SERVICES + units).sort)
      value.("users.login", %w[root ops deploy])
      value.("users.accounts", ACCOUNTS)
      units.each { |unit| value.("service:#{unit}", { "active" => "active", "enabled" => "enabled" }) if facts.key?("service:#{unit}") }
      ubuntu(value, pro:, deviates:, now:) if distribution == :ubuntu
      facts
    end

    def ubuntu(value, pro:, deviates:, now:)
      value.("pro.attached", pro)
      value.("pro.services", pro ? %w[esm-apps esm-infra] : [])
      value.("pro.contract_expires", pro ? (now + 200.days).utc.to_date.iso8601 : "not_present")
      value.("kernel.metapackage", %w[linux-generic])
      value.("needrestart.mode", deviates ? "a" : "l")
      value.("snaps.count", deviates ? 3 : 0)
    end

    # The fact of each rule at its passing value, or at its failing one. Rules that share a fact share the value: a failing one decides.
    def rule_facts(distribution, failing)
      rules(distribution).sort_by { |key, _| failing.include?(key) ? 1 : 0 }.to_h do |key, (fact, values)|
        # Password quality that was never set up cannot be read, as on a stock server: "not readable", not a failure.
        next [ fact, stock.fetch(fact) ] if failing.include?(key) && fact.start_with?("pwquality.")
        # What a stock server says there, such as not_mounted or built_in, where that fails.
        next [ fact, stock.fetch(fact) ] if failing.include?(key) && fact.match?(KERNEL_AND_MOUNTS) && !passes?(values, stock.dig(fact, "value"))

        [ fact, { "state" => "ok", "value" => values.fetch(failing.include?(key) ? "fail" : "pass"), "reason" => nil } ]
      end
    end

    def passes?(values, value) = [ values.fetch("pass"), *values["also_pass"] ].include?(value)

    # { key without prefix => [fact, { "pass" =>, "fail" => }] }
    def rules(distribution)
      (@rules ||= {})[distribution] ||= begin
        values = YAML.safe_load_file(Rails.root.join(VALUES.fetch(distribution)))
        YAML.safe_load_file(Rails.root.join(RULES.fetch(distribution))).fetch("rules").to_h do |rule|
          [ rule.fetch("key").delete_prefix(PREFIX), [ rule.fetch("fact"), values.fetch(rule.fetch("key")) ] ]
        end
      end
    end

    def stock = @stock ||= JSON.parse(Rails.root.join(STOCK).read)

    private_class_method :ubuntu, :rule_facts, :passes?, :rules, :stock
  end
end
