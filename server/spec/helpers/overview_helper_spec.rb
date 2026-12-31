require "rails_helper"

# The overview's words for what its request spec does not build (UX-OVERVIEW #541): several sources behind, many packages or CVEs, a
# first import, checks that fail now.
RSpec.describe OverviewHelper, type: :helper do
  let(:now) { Time.utc(2027, 1, 5, 12) }

  def source(kind, key = kind.to_s, at: now - 9.days, stale: true, on: true, day: nil) = DataFreshness::Source.new(kind:, key:, at:, stale:, on:, day:)

  def freshness(*sources)
    DataFreshness.new(advisories: [], trackers: [], signals: []).tap { |data| data.instance_variable_set(:@sources, sources) }
  end

  def entry(kind, **) = FleetActivity::Entry.new(kind:, at: now, **)

  it "names each source that is behind, and one line for them all when there are many" do
    debian = source(:advisories, "Debian:13")
    kev = source(:kev, at: nil)
    expect(helper.exposure_warnings(freshness(debian, kev), now)).to eq([ "Debian 13 advisories are 9 days old, so exposure may read low", "CISA’s list was never imported, so exposure may read low" ])
    expect(helper.exposure_warnings(freshness(source(:triage, "debian", at: now - 30.hours)), now)).to eq([ "Debian's tracker is 30 hours old, so exposure may read wrong" ])
    expect(helper.exposure_warnings(freshness(debian, kev, source(:epss)), now)).to eq([ "3 data sources are out of date or not imported, so exposure may read wrong" ])
  end

  it "says what to do about the data: refresh it, or import it where this server does not" do
    debian = source(:advisories, "Debian:13")
    kev = source(:kev, at: nil)
    expect(helper.data_action_words(freshness(debian, kev), now)).to eq([ "Refresh 2 data sources", "Debian 13 advisories out of date; CISA’s list never imported." ])
    expect(helper.data_action_words(freshness(debian), now)).to eq([ "Refresh the Debian 13 advisories", "Last updated on 27 December 2026." ])
    expect(helper.data_action_words(freshness(source(:kev, at: nil, on: false)), now)).to eq([ "Import CISA’s list", "Never imported. This server does not refresh it by itself." ])
    expect(helper.data_action_words(freshness(source(:epss, on: false, day: Date.new(2027, 1, 1))), now)).to eq([ "Import the exploit scores", "The newest are from 1 January. This server does not refresh them by itself." ])
  end

  it "gives a source that is off its state, never as current" do
    rows = helper.data_rows(freshness(source(:advisories, "Debian:13"), source(:triage, "debian"), source(:kev, at: nil, on: false), source(:epss, stale: false, on: false, day: Date.new(2027, 1, 4))), now)
    expect(rows.map(&:first)).to eq([ "Debian 13 advisories", "Debian's tracker", "Known exploited (CISA KEV)", "Exploit scores (FIRST EPSS)" ])
    expect(rows.map(&:last)).to eq([ false, false, false, true ])
    expect(rows.map(&:second).last(2)).to eq([ "Turned off", "Yesterday, refresh off" ])
  end

  it "counts packages and flaws beyond the first few" do
    action = FleetNextActions::Action.new(kind: :update, hosts: 4, known_exploited: true, sources: %w[a b c d e], cves: %w[CVE-2027-1001 CVE-2027-1002])
    expect(helper.action_reasons(action, nil, 25)).to eq([ "Has fixes for 2 known exploited flaws in a, b, c and 2 other packages." ])
    action = FleetNextActions::Action.new(kind: :package, hosts: 40, known_exploited: true, source: "samba", sources: %w[samba sudo curl])
    expect(helper.action_reasons(action, nil, 25)).to eq([ "Has the fix for a known exploited flaw, as do sudo and curl.", "Up to 25 hosts at a time." ])
  end

  it "says how many silent hosts are likely terminated" do
    expect([ [ 1, 0 ], [ 3, 0 ], [ 1, 1 ], [ 3, 3 ], [ 3, 1 ], [ 3, 2 ] ].map { |silent, terminated| helper.silent_reason(silent, terminated) }).to eq([
      "Shown as last known until it reports again.", "Shown as last known until they report again.", "It is likely terminated.", "All are likely terminated.", "1 is likely terminated.", "2 are likely terminated."
    ])
  end

  it "tells a first import from new advisories, a check that fails now from one fixed, and many CVEs by their number" do
    expect(helper.activity_words(entry(:many_advisories, count: 2_000, more: true))).to eq("More than 2,000 new advisories imported.")
    expect(helper.activity_words(entry(:failing, count: 1, hosts: 1, names: [ "Web" ]))).to eq("Web now fails 1 check it passed before.")
    expect(helper.activity_words(entry(:failing, count: 5, hosts: 2))).to eq("2 hosts now fail 5 checks they passed before.")
    expect(helper.activity_words(entry(:listed, hosts: 3, cves: Array.new(4) { |i| "CVE-2027-100#{i}" }))).to eq("CISA listed 4 CVEs as exploited. 3 hosts affected.")
  end

  it "says in the strip what fixes a known exploited flaw, by a package or by all of them" do
    overview = instance_double(FleetOverview, known_exploited: 40)
    reasons = ->(beyond: nil, **action) { helper.flaw_reasons(instance_double(FleetNextActions, urgent: FleetNextActions::Action.new(known_exploited: true, **action), limit: 25, beyond:), overview) }
    expect(reasons.(kind: :package, hosts: 40, source: "samba", sources: %w[samba sudo], left_silent: 2, unfixed: 0)).to eq([
      "An update of all packages has fixes for known exploited flaws in samba and sudo. 40 hosts have an old samba.", "Up to 25 hosts at a time.", "2 are silent.", "Another known exploited flaw has no fix yet." ])
    expect(reasons.(kind: :update, hosts: 4, sources: %w[curl samba], cves: %w[CVE-2027-1001 CVE-2027-1002], left_silent: 1, beyond: 1)).to eq([
      "An update of all packages has fixes for 2 known exploited flaws in curl and samba.", "1 more is silent.", "1 more is not fixed by it." ])
  end
end
