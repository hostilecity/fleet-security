require "rails_helper"

# How old the data is, in one list (UX-OVERVIEW #541): the overview's Data section and the line at the foot of the navigation.
RSpec.describe DataFreshness, type: :model do
  let(:now) { Time.current }

  def advisories!(ecosystem, at)
    AdvisoryImport.create!(origin: "file", source: "x", feed: Ecosystems.feed(ecosystem), full: true, state: "succeeded", ecosystems: [ ecosystem ], started_at: at, finished_at: at)
  end

  def signal!(signal, at, **) = SignalImport.create!(signal:, origin: "file", source: "x", state: "succeeded", started_at: at, finished_at: at, **)

  def triage!(at) = TriageImport.create!(tracker: "debian", origin: "file", source: "x", state: "succeeded", releases: [ "trixie" ], started_at: at, finished_at: at)

  def names(sources) = sources.map { |source| [ source.kind, source.key ] }

  it "lists what the active hosts' findings depend on, and calls nothing current that was never imported" do
    fresh = described_class.read(now:)
    expect(names(fresh.sources)).to eq([ [ :advisories, "Debian:13" ], [ :advisories, "Ubuntu:26.04:LTS" ], [ :triage, "debian" ], [ :triage, "ubuntu" ], [ :kev, "kev" ], [ :epss, "epss" ] ])
    expect(fresh.behind).to eq(fresh.sources)

    host = enrolled_host.first
    HostComplianceSummary.where(host_id: host.id).update_all(distribution: "Debian:13")
    advisories!("Debian:13", now - 2.hours)
    triage!(now - 2.hours)
    signal!("kev", now - 2.hours)
    signal!("epss", now - 2.hours, score_date: now.to_date)
    fresh = described_class.read(now:)
    expect(names(fresh.sources)).to eq([ [ :advisories, "Debian:13" ], [ :triage, "debian" ], [ :kev, "kev" ], [ :epss, "epss" ] ]) # no Ubuntu host: its data decides nothing
    expect(fresh).to be_current
  end

  it "is behind when one source is old, by the scores' own date for EPSS" do
    HostComplianceSummary.where(host_id: enrolled_host.first.id).update_all(distribution: "Debian:13")
    advisories!("Debian:13", now - 2.hours)
    triage!(now - 2.hours)
    signal!("kev", now - 2.hours)
    signal!("epss", now - 2.hours, score_date: now.to_date - 9) # the source still answers, with old scores
    behind = described_class.read(now:).behind
    expect(names(behind)).to eq([ [ :epss, "epss" ] ])
    expect(behind.sole.age_in_days(now)).to eq(9)
  end

  it "keeps a copy for the navigation: no statement until it runs out, and no line when it cannot be read" do
    allow(Rails.configuration.x.data_freshness).to receive(:kept).and_return(60)
    described_class.forget
    expect(count_queries { described_class.cached }).to be_between(1, 4)
    expect(count_queries { described_class.cached }).to eq(0)
    allow(Process).to receive(:clock_gettime).and_wrap_original { |original, *args| args == [ Process::CLOCK_MONOTONIC ] ? original.call(*args) + 61 : original.call(*args) }
    expect(count_queries { described_class.cached }).to be_between(1, 4)
    described_class.forget
    allow(described_class).to receive(:read).and_raise(ActiveRecord::StatementInvalid, "gone")
    expect(described_class.cached).to be_nil
  end
end
