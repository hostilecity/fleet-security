require "rails_helper"

# What the Vulnerabilities tab and the host list say of deadlines is what Deadlines::State says of each finding (SLA-POLICY #551, ADR
# 0051): the filter's SQL, a row's one finding of each kind, and the list of hosts behind the fleet's count, over random states.
RSpec.describe HostFindingDeadlines do
  include ActiveSupport::Testing::TimeHelpers

  let(:now) { Time.utc(2026, 12, 20, 12) }
  let(:host) { enrolled_host(tags: %w[web]).first }

  before { travel_to(now) }

  def pick(random, list) = list[random.rand(list.size)]

  # One host with 25 findings in random states, under a random policy, with data that is fresh, old or missing.
  def random_host(random)
    import_kev(kev_file("CVE-2026-91000")) if random.rand < 0.7
    AdvisoryImport.create!(origin: "file", source: "x", feed: "debian", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: now, finished_at: now) if random.rand < 0.8
    record_inventory(host) if random.rand < 0.9
    package_set!(host, at: pick(random, [ now - 1.hour, now - 1.hour, now - 20.days ]))
    vulns_evaluated!(host) if random.rand < 0.9
    25.times do |i|
      rule = pick(random, %w[F1 F1 F1 K1 K2 N4 L5] + [ nil ])
      finding, = findings!(host, pick(random, Advisory::SEVERITIES), rule:, kev: random.rand < 0.2, source: "acme")
      finding.update_columns(package: "package-#{i % 6}", fix_since: pick(random, [ nil, now - 40.days, now - 20.days, now - 5.days ]))
      finding.advisory.update_columns(aliases: %w[CVE-2026-91000]) if random.rand < 0.15
    end
    HostComplianceSummary.where(host_id: host.id).update_all(vuln_evaluated: HostVulnerabilityEvaluation.exists?(host_id: host.id))
    days = DeadlinePolicy::TERMS.filter_map { |term| [ term, 2 + random.rand(60) ] if random.rand < 0.7 }.to_h.presence || { "high" => 30 }
    Deadlines.set_policy!(days:, tag_days: random.rand < 0.4 ? { "web" => { days.keys.first => 1 } } : {}, actor: Audit::SYSTEM)
    Deadlines.work! if random.rand < 0.9
    DeadlineQueueEntry.where(host_id: host.id).delete_all if random.rand < 0.5
    travel_to(now + 1.day) if random.rand < 0.3 # a day may have passed since the counts
  end

  40.times do |seed|
    it "says the same as Deadlines::State of every finding (#{seed})" do
      random_host(Random.new(seed))
      findings = VulnerabilityFinding.active.where(host_id: host.id).joins(:advisory).select("vulnerability_findings.*, advisories.severity AS severity").to_a
      state = Deadlines::State.new(findings, caveats: described_class.caveats([ host.id ]))
      deadlines = described_class.new(Host.find(host.id))
      open = VulnerabilityFinding.active.where(host_id: host.id).joins(:advisory)
      shown = findings.reject { |finding| finding.bucket.in?(VulnerabilityTriage::BUCKETS.values_at("low_risk", "ignorable")) }
      { "overdue" => findings, "unknown" => shown }.each do |filter, among|
        expect(deadlines.filter(open, filter).pluck(:id)).to match_array(among.select { |finding| state[finding].state == filter }.map(&:id)), filter
      end

      groups = findings.select { |finding| finding.bucket == described_class::FIX }.group_by { |finding| [ finding.package, finding.bucket_rule.in?(VulnerabilityTriage::RULE_IDS.values_at("K1", "K2")) ] }
      rows = groups.keys.to_h { |package, kernel| [ Data.define(:package, :architecture, :kernel) { def merged? = false }.new(package:, architecture: "amd64", kernel:), kernel ] }
      deadlines.load(open, fix: rows, attention: [])
      rows.each_key { |row| expect(deadlines[row]).to eq(described_class.worst(groups.fetch([ row.package, row.kernel ]).map { |finding| state[finding] })) }

      expect(FleetList.new(deadline: "overdue").total.positive?).to eq(deadlines.overdue.positive?)
      # A host whose data cannot be relied on is listed also when none of its findings shows it.
      listed = FleetList.new(deadline: "unknown").total.positive?
      expect(listed).to be(true) if findings.any? { |finding| finding.bucket == described_class::FIX && state[finding].state == "unknown" }
      expect(findings.any? { |finding| finding.bucket == described_class::FIX && state[finding].state == "unknown" }).to be(true) if listed && Deadlines::Totals.load(DeadlinePolicy.current).hosts_unknown.zero?
    end
  end

  it "says a row is not known while CISA's list names one of its findings that is not flagged yet, though another is due first" do
    record_inventory(host)
    AdvisoryImport.create!(origin: "file", source: "x", feed: "debian", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: now, finished_at: now)
    import_kev(kev_file("CVE-2026-91000"))
    package_set!(host)
    vulns_evaluated!(host)
    HostComplianceSummary.where(host_id: host.id).update_all(vuln_evaluated: true)
    first, listed = findings!(host, "high", "high", rule: "F1")
    [ first, listed ].zip([ 9.days.ago, 2.days.ago ]) { |finding, since| finding.update_columns(package: "openssl", fix_since: since) }
    listed.advisory.update_columns(aliases: %w[CVE-2026-91000])
    Deadlines.set_policy!(days: { known_exploited: 7, high: 30 }, actor: Audit::SYSTEM)
    Deadlines.work!
    row = Data.define(:package, :architecture) { def merged? = false }.new(package: "openssl", architecture: "amd64")
    deadlines = described_class.new(host)
    deadlines.load(VulnerabilityFinding.active.where(host_id: host.id).joins(:advisory), fix: { row => false }, attention: [])
    expect(deadlines[row].to_h).to include(state: "unknown", reason: "not_worked_out")
  end

  it "says nothing is unknown of a retired host" do
    random_host(Random.new(1))
    Host.where(id: host.id).update_all(enrollment_state: "retired")
    expect(described_class.new(Host.find(host.id)).filter(VulnerabilityFinding.joins(:advisory), "unknown").count).to eq(0)
  end
end
