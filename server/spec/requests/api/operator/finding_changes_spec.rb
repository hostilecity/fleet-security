require "rails_helper"

# Following changes to findings with updated_since (API-FINDINGS #553, ADR 0041, FR-6.7): none is missed whatever order
# transactions commit in, none is read twice by two follow-ups, and a deletion is told. Outside the test transaction, since
# the position is about committed transactions, on real connections.
RSpec.describe "Operator API finding changes", type: :request do
  self.use_transactional_tests = false

  include OperatorReads

  let!(:host) { create(:host, :active) }

  after do
    ActiveRecord::Base.connection.execute("SET session_replication_role = replica") # hosts and audit are protected
    [ VulnerabilityFinding, FindingDeletion, HostVulnerabilityEvaluation, HostPackageSet, Advisory, AuditEntry ].each(&:delete_all)
    ActiveRecord::Base.connection.execute("DELETE FROM host_compliance_summaries; DELETE FROM host_compliance_recounts; DELETE FROM service_credentials; DELETE FROM hosts")
  ensure
    ActiveRecord::Base.connection.execute("SET session_replication_role = DEFAULT")
  end

  # Runs work in a transaction of another connection and keeps it open while the block runs; it has committed on return,
  # whatever the block raised, so a failure never leaves it open for the cleanup to wait on.
  def while_open(work)
    written, commit = Array.new(2) { Concurrent::CountDownLatch.new(1) }
    thread = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do
        ActiveRecord::Base.transaction do
          work.call
          written.count_down
          commit.wait
        end
      end
    end
    written.wait
    yield
  ensure
    commit.count_down
    thread.join
  end

  # Waits until every transaction that ran when it was called has ended. One of another database counts too (transaction ids
  # are the whole server's), and the suite's other processes use the same server.
  def settle
    connection = ActiveRecord::Base.connection
    last = connection.select_value("SELECT pg_current_xact_id()::text::bigint")
    Timeout.timeout(120) { sleep 0.02 until connection.uncached { connection.select_value("SELECT #{FindingChanges::POSITION_SQL}") } > last }
  end

  def follow(token, **params) = pages("/findings", "findings.response", params.merge(updated_since: token))
  def changed(answers) = answers.flat_map { |answer| answer["findings"].map { |finding| [ finding["id"], finding["bucket"] || finding["state"] ] } }

  # A listing's place to follow from. Settled first: with an older transaction open, it would lie before the findings just
  # made, and the first follow-up would repeat them (the last example).
  def start(path = "/findings", schema = "findings.response", **params)
    settle
    pages(path, schema, params).last["updated_since"]
  end

  def move!(finding, rule) = finding.update!(bucket: VulnerabilityTriage::BUCKETS.fetch(VulnerabilityTriage::RULES.fetch(rule)), bucket_rule: VulnerabilityTriage::RULE_IDS.fetch(rule), kev: false)

  it "gives a change that commits after a later one, once, in the next follow-up" do
    slow, quick = findings!(host, "high", "high", rule: "L5")
    token = start
    during = nil
    # slow's updated_at is now, and it commits last.
    while_open(-> { move!(VulnerabilityFinding.find(slow.id), "N1") }) do
      move!(quick, "F1")
      during = follow(token)
      expect(changed(during)).to eq([]) # quick's waits too: its transaction is newer than the one still open
      expect(during.last["changes_waiting"]).to be(true) # and the answer says so (review of #596, S3)
      expect(read!("/hosts/#{create(:host, :active).id}/findings", "host-findings.response")["changes_waiting"]).to be(false) # none of that host's
    end
    settle
    after = follow(during.last["updated_since"])
    expect(changed(after)).to eq([ [ slow.id, "attention" ], [ quick.id, "fix" ] ])
    expect(changed(follow(after.last["updated_since"]))).to eq([])
    expect(json["changes_waiting"]).to be(false)
  end

  it "misses nothing, and repeats nothing in later follow-ups, while findings open, change and resolve between pages and follow-ups" do
    findings = findings!(host, *%w[low] * 12, rule: "L5")
    seen = {}
    apply = lambda do |answer|
      answer["findings"].each { |finding| seen[finding["id"]] = finding.slice("state", "bucket") }
      answer["deleted"].each { |finding| seen.delete(finding["id"]) }
    end
    settle
    answer = read!("/findings", "findings.response", limit: 5)
    apply.(answer)
    move!(findings[0], "N1") # on a page already read
    move!(findings[11], "F1") # on one not read yet
    pages("/findings", "findings.response", limit: 5, cursor: answer["next_cursor"]).each(&apply)
    listed = json["updated_since"]

    # A follow-up that is itself paged while rows change: what changes meanwhile is above its end.
    findings[1..6].each { |finding| move!(finding, "F1") }
    settle
    page = read!("/findings", "findings.response", updated_since: listed, limit: 3)
    apply.(page)
    first = changed([ page ])
    move!(findings[1], "N1")
    findings[2].update!(state: "resolved", resolution: "fixed", resolved_at: Time.current, bucket: nil, bucket_rule: nil, kev: nil)
    opened = findings!(host, "high", rule: "F1").first
    first_rest = follow(listed, limit: 3, cursor: page["next_cursor"]).each(&apply)
    first += changed(first_rest)
    expect(first).to eq(first.uniq(&:first)) # no finding twice in one follow-up
    settle
    second = follow(first_rest.last["updated_since"], limit: 2).each(&apply)
    expect(changed(second).map(&:first)).to eq([ findings[1].id, findings[2].id, opened.id ])
    expect(changed(follow(second.last["updated_since"]))).to eq([])

    now = VulnerabilityFinding.all.to_h { |f| [ f.id, { "state" => f.state, "bucket" => VulnerabilityTriage.bucket_for(f.bucket) } ] }
    expect(seen).to eq(now)
  end

  it "tells of a finding retention deleted, in its place among the changes, for the fleet, a host and a package" do
    gone, kept = findings!(host, "low", "low", state: "resolved")
    elsewhere_host = create(:host, :active)
    fleet = start
    mine, theirs = [ host, elsewhere_host ].map { |each| start("/hosts/#{each.id}/findings", "host-findings.response") }
    by_package = start(package: kept.package)
    gone.update_columns(resolved_at: 100.days.ago)
    expect(Retention.prune!["vulnerability_findings"]).to eq(1)
    settle
    deleted = [ { "id" => gone.id, "host_id" => host.id } ]
    answer = follow(fleet).last
    expect(answer).to include("deleted" => deleted, "findings" => [])
    expect(read!("/hosts/#{host.id}/findings", "host-findings.response", updated_since: mine)["deleted"]).to eq(deleted)
    expect(read!("/hosts/#{elsewhere_host.id}/findings", "host-findings.response", updated_since: theirs)["deleted"]).to eq([])
    expect(follow(by_package, package: kept.package).last["deleted"]).to eq([])
    expect(follow(answer["updated_since"]).last["deleted"]).to eq([])
    expect(start && json["deleted"]).to eq([]) # a listing has none
  end

  it "follows one host's changes, and an update that changes nothing shown is no change" do
    finding = findings!(host, "low", rule: "L5").first
    another = findings!(create(:host, :active), "low", rule: "L5").first
    path = "/hosts/#{host.id}/findings"
    token = start(path, "host-findings.response")
    move!(another, "F1")
    finding.update_columns(updated_at: 1.minute.from_now)
    settle
    answer = read!(path, "host-findings.response", updated_since: token)
    expect(answer["findings"]).to eq([])
    move!(finding, "F1")
    settle
    expect(read!(path, "host-findings.response", updated_since: answer["updated_since"])["findings"].map { |f| f["id"] }).to eq([ finding.id ])
  end

  it "reads a fleet's changes a bounded number of rows at a time" do
    stub_const("FleetFindings::SPAN", 4)
    token = start(package: "acme-x")
    findings!(host, *%w[low] * 9)
    mine = findings!(host, "low").first.tap { |finding| finding.update!(package: "acme-x") }
    settle
    answers = follow(token, package: "acme-x")
    expect(answers.size).to be > 1
    expect(changed(answers).map(&:first)).to eq([ mine.id ])
  end

  it "refuses a position from a restored or rolled back database, and one older than deletions are kept: start again" do
    findings!(host, "low", "low")
    token = start
    cursor = read!("/findings", "findings.response", limit: 1)["next_cursor"]
    refuse = lambda do |params|
      read("/findings", params)
      expect_refusal(:conflict, "resync_required")
    end
    travel_to(FindingChanges::FOLLOWED_FOR.from_now + 1.minute) { refuse.({ updated_since: token }) }
    travel_to((FindingChanges::FOLLOWED_FOR - 1.day).from_now) { expect(follow(token)).to be_present }
    ahead = OperatorApi::Cursor.encode("changes", [ "findings", nil, [] ], { "m" => 2**60, "t" => Time.current.to_i, "e" => FindingChanges.epoch_digest(ActiveRecord::Base.connection.select_value("SELECT #{FindingChanges::EPOCH_SQL}")) })
    refuse.({ updated_since: ahead }) # a position this server has not reached
    stub_const("FindingChanges::EPOCH_SQL", "'another history'")
    refuse.({ updated_since: token })
    refuse.({ cursor:, limit: 1 })
  end

  it "repeats once, in a later follow-up, a finding made just before the listing while an older transaction was open" do
    finding = listing = nil
    while_open(-> { ActiveRecord::Base.connection.select_value("SELECT pg_current_xact_id()::text") }) do
      finding = findings!(host, "low", rule: "L5").first
      listing = read!("/findings", "findings.response")
      2.times { listing["updated_since"] = follow(listing["updated_since"]).last["updated_since"] } # held back, so not yet (N1)
      expect(json["findings"]).to eq([])
    end
    settle
    first = follow(listing["updated_since"])
    expect([ changed([ listing ]), changed(first) ]).to eq([ [ [ finding.id, "low_risk" ] ] ] * 2)
    expect(changed(follow(first.last["updated_since"]))).to eq([])
  end

  it "keeps a deletion a day longer than a position can be followed from, then drops it" do
    findings!(host, "low", "low", state: "resolved").each(&:destroy!)
    first, second = FindingDeletion.order(:id).to_a
    first.update_columns(deleted_at: (FindingChanges::FOLLOWED_FOR + 23.hours).ago)
    second.update_columns(deleted_at: (FindingChanges::FOLLOWED_FOR + 25.hours).ago)
    RetentionPruneJob.perform_now(dry_run: true)
    expect(FindingDeletion.count).to eq(2)
    RetentionPruneJob.perform_now
    expect(FindingDeletion.ids).to eq([ first.id ])
  end

  # A column added to the table is either one a client is told of, and so in the trigger, or listed here.
  it "stamps a finding when any column shown of it changes" do
    trigger = ActiveRecord::Base.connection.select_value("SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = 'vulnerability_findings_changed'")
    watched = trigger.scan(/old\.(\w+)/).flatten.uniq
    # fix_since moves only with bucket, and is shown with the deadline, which is read now.
    expect(VulnerabilityFinding.column_names - watched).to match_array(%w[id host_id advisory_id package architecture created_at updated_at changed_tx fix_since])
  end
end
