require "rails_helper"

# When a load test must end by itself (AC-5.4, ADR 0039): each rule on both sides of its threshold.
RSpec.describe LoadTest::Limits do
  let(:gb) { described_class::GB }
  let(:mb) { described_class::MB }
  let(:well) do
    { unanswered: 0, slow: 0, ended: nil, disk_bytes: 100 * gb, disk_free_bytes: 60 * gb, disk_used_bytes: gb, disk_needed_bytes: 2 * gb, memory_free_bytes: 4 * gb,
      setup: 1, setup_limit: 10, running: nil, minutes: 60 }
  end

  def broken(**readings) = described_class.broken(**well, **readings)

  it "lets a test go on while all is well" do
    expect(broken).to be_nil
    expect(broken(setup: nil, running: 1)).to be_nil
  end

  it "ends it when the real server does not answer for 30 seconds" do
    expect(broken(unanswered: 29.9)).to be_nil
    expect(broken(unanswered: 30)).to eq([ "unanswered", nil ])
  end

  it "ends it after three slow answers in a row" do
    expect(broken(slow: 2)).to be_nil
    expect(broken(slow: 3)).to eq([ "slow", nil ])
  end

  it "ends it when under 10 GB of the disk is free, or under a tenth if that is more" do
    expect(broken(disk_free_bytes: 10 * gb)).to be_nil
    expect(broken(disk_free_bytes: (10 * gb) - 1)).to eq([ "disk", (10 * gb) - 1 ])
    expect(broken(disk_bytes: 500 * gb, disk_free_bytes: 50 * gb)).to be_nil
    expect(broken(disk_bytes: 500 * gb, disk_free_bytes: (50 * gb) - 1)).to eq([ "disk", (50 * gb) - 1 ])
  end

  it "ends it when it uses more than 1.5 times the disk it should need" do
    expect(broken(disk_used_bytes: 3 * gb)).to be_nil
    expect(broken(disk_used_bytes: (3 * gb) + 1)).to eq([ "disk_used", (3 * gb) + 1 ])
  end

  it "ends it when the server has under 512 MB of memory available" do
    expect(broken(memory_free_bytes: 512 * mb)).to be_nil
    expect(broken(memory_free_bytes: (512 * mb) - 1)).to eq([ "memory", (512 * mb) - 1 ])
  end

  it "ends it when one of its own processes ended" do
    expect(broken(ended: :postgres)).to eq([ "process", nil ])
  end

  it "ends it when the set-up takes longer than its limit, and otherwise after its time, counted from the set-up's end" do
    expect(broken(setup: 9.9)).to be_nil
    expect(broken(setup: 10)).to eq([ "setup_time", 10 ])
    expect(broken(setup: nil, running: 59.9)).to be_nil
    expect(broken(setup: nil, running: 60)).to eq([ "time", 60 ])
  end

  it "names the real server's trouble before the test's own" do
    expect(broken(slow: 3, ended: :fill, disk_free_bytes: 0, running: 60).first).to eq("slow")
    expect(broken(ended: :postgres, disk_free_bytes: 0).first).to eq("disk") # why PostgreSQL ended
  end

  it "counts real hosts as gone from 2 on, and from a twentieth of those online at the start" do
    gone = ->(count, online) { described_class.hosts_gone?(count, online) }
    expect([ gone.(1, 1), gone.(1, 14), gone.(2, 14), gone.(2, 40) ]).to eq([ false, false, true, true ])
    expect([ gone.(4, 100), gone.(5, 100) ]).to eq([ false, true ])
  end

  it "says how much disk and time a test needs, by hosts and data" do
    expect(described_class.disk_needed(300, "realistic")).to eq(gb + (600 * mb))
    expect(described_class.disk_needed(1_000, "light")).to eq(gb + (1_000 * 32 * 1024))
    expect(described_class.setup_minutes(300, "realistic")).to eq(10) # at least
    expect(described_class.setup_minutes(1_000, "realistic")).to eq(11) # twice what the page says
  end

  it "says how many hosts fit" do
    fit = ->(free, data = "realistic") { described_class.hosts_that_fit(data, disk_bytes: 50 * gb, disk_free_bytes: free) }
    expect(fit.(60 * gb)).to eq(1_000)
    expect(fit.((11 * gb) + (200 * mb))).to eq(100)
    expect(fit.((11 * gb) + mb)).to be_nil
    expect(fit.((11 * gb) + mb, "light")).to eq(32)
  end
end
