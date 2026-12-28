require "rails_helper"

# Many CVEs at once (CVE-SEARCH #554, FR-6.4): the search's answers are each CVE's own (FleetCve), in every state one can be in.
RSpec.describe FleetCves do
  include ActiveJob::TestHelper
  include OperatorReads # statements

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let(:ids) { %w[CVE-2099-0001 CVE-2099-0002 CVE-2099-0003 CVE-2099-0004 CVE-2099-0404] }
  let(:ubuntu) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }

  def import!(*records)
    import_advisories(*records, full: true)
    perform_evaluation_jobs
    VulnerabilityMatcher.match!(Host.in_fleet.ids)
  end

  def alone(id)
    summary = FleetCve.new(id).summary
    [ summary.answer, summary.hosts, summary.affected, summary.not_affected, summary.not_known, FleetCveHosts.new(FleetCve.new(id)).figures.last_known ]
  end

  def together(list = ids)
    many = described_class.new(list)
    many.counts.transform_values { |c| [ c.answer, c.hosts, c.affected, c.not_affected, c.not_known, c.last_known ] }
  end

  def expect_the_same(what) = expect([ what, together ]).to eq([ what, ids.index_with { |id| alone(id) } ])

  it "counts each as its own answer does, whatever the hosts and the data are like" do
    old = [ [ "openssl", "3.5.0-1", "openssl" ], [ "curl", "8.0-1", "curl" ] ]
    fixed = [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ], [ "curl", "9.0-1", "curl" ] ]
    hosts = [ old, fixed, fixed, [ [ "bash", "5.2", "bash" ] ] ].map { |packages| debian_host(packages:) }
    hosts << debian_host(os: ubuntu, packages: old) << debian_host(os: ubuntu, packages: fixed) << debian_host(os: { "id" => "ubuntu", "version_id" => "26.10", "pretty_name" => "Ubuntu 26.10" })
    debian_host(packages: nil)
    create(:host, :retired)
    records = [ osv_record(id: "DEBIAN-CVE-2099-0001", fixed: "3.5.1-1+deb13u1"), osv_record(id: "DSA-9001-1", fixed: "3.5.1-1+deb13u1", aliases: %w[CVE-2099-0001 CVE-2099-0002]),
                osv_record(id: "DEBIAN-CVE-2099-0003", package: "curl", fixed: nil, withdrawn: "2026-12-01T00:00:00Z"), osv_record(id: "DEBIAN-CVE-2099-0004", package: "curl", fixed: "8.5-1") ]
    ubuntu_records = [ osv_record(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS", fixed: "3.5.1-1+deb13u1", upstream: %w[UBUNTU-CVE-2099-0001 UBUNTU-CVE-2099-0004]) ]
    import!(*records, *ubuntu_records)
    expect_the_same("matched")
    expect(together.transform_values(&:first)).to eq("CVE-2099-0001" => "affected", "CVE-2099-0002" => "affected", "CVE-2099-0003" => "not_known", "CVE-2099-0004" => "affected", "CVE-2099-0404" => "not_known")

    second = HostVulnerabilityEvaluation.find_by!(host: hosts[1])
    second.update!(not_evaluated: [ { "advisory" => "DSA-9001-1" } ], not_evaluated_count: 1)
    expect_the_same("a pair not compared")
    second.update!(not_evaluated_count: 2)
    expect_the_same("a list of pairs that was cut")
    second.update!(not_evaluated: [], not_evaluated_count: 0)
    HostPackageSet.where(host: hosts[2]).update_all(received_at: 4.days.ago)
    hosts.first(2).each { |host| HostLiveness.find_or_initialize_by(host_id: host.id).update!(liveness_status: "offline", last_seen_at: 2.days.ago) }
    HostPackageSet.where(host: hosts.first(2)).update_all(received_at: 2.days.ago)
    expect_the_same("an old report, and silent hosts")
    expect(together["CVE-2099-0001"].last).to be_positive
    HostJobRequest.create!(host_id: hosts[3].id, kind: "matching", requested_at: Time.current, check_at: Time.current)
    expect_the_same("a host being matched")
    run = EvaluationRun.create!(kind: "advisories", scope: {}, state: "running")
    expect_the_same("a run")
    run.destroy!

    report_packages(hosts[3], [ [ "openssl", "3.6.0-1~bpo13+1", "openssl" ] ])
    VulnerabilityMatcher.match!([ hosts[3].id ])
    expect_the_same("a backport with no data of its release")
    import!(*records, *ubuntu_records, osv_record(id: "DEBIAN-CVE-2099-0099", package: "other", ecosystem: "Debian:14"))
    expect(ChunkMatch.where(keep_only: true)).to exist
    expect_the_same("a backport the matcher has no evidence for")

    import!(*records, *ubuntu_records, %({"id": "DEBIAN-CVE-2099-0002", "affected": [{"package": {"ecosystem": "Debian:13", "name"))
    expect_the_same("an unreadable record of one of them")
    AdvisoryImport.where("'Debian:13' = ANY (ecosystems)").update_all(finished_at: 60.days.ago)
    expect_the_same("Debian's data out of date, Ubuntu's not")
  end

  it "takes the same statements for one CVE and fifty, on one host and more, and answers no more than fifty" do
    debian_host
    import!(osv_record(id: "DEBIAN-CVE-2099-0001"))
    one = statements { described_class.new(ids.first(1)).counts }.size
    3.times { debian_host }
    VulnerabilityMatcher.match!(Host.ids)
    list = (1..60).map { |i| format("CVE-2099-%04d", i) }
    many = nil
    expect(statements { many = described_class.new(list).counts }.size).to eq(one)
    expect(many.keys).to eq(list.first(50))
    expect(described_class.new([]).counts).to eq({})
  end

  it "never reads an id of an advisory as part of the statement" do
    debian_host
    import!(osv_record(id: "DSA-UNCOMPARED-HOLDING-1", aliases: %w[CVE-2099-0001]))
    expect(together(%w[CVE-2099-0001])["CVE-2099-0001"].first).to eq("affected")
    expect(FleetCveHosts.new(FleetCve.new("CVE-2099-0001")).figures.affected).to eq(1)
  end
end
