require "rails_helper"

# Whether the server is large enough for a load test (LT-WARNING), on both sides of each line.
RSpec.describe LoadTest::Sizing do
  gb = 1024**3

  # A server on which nothing was set by hand, unless the settings say so.
  define_method(:sizing) do |hosts, cores: 16, memory: 32, **more|
    described_class.new(hosts:, cores:, memory: memory * gb, limit_cores: cores - 0.5, limit_memory: (memory * gb / 2).clamp(3 * gb, 8 * gb), web_processes: cores, **more)
  end

  it "is short of cores above 3,500 hosts for each core that a test may use" do
    expect(sizing(5_250, cores: 2).short).to eq([])
    expect(sizing(5_251, cores: 2)).to have_attributes(short: [ :cores ], cores_needed: 3, cores_set_by_hand?: false)
    expect(sizing(10_000, cores: 2).cores_needed).to eq(4)
    expect(sizing(10_500, limit_cores: 3)).to have_attributes(short: [], cores_set_by_hand?: true)
    expect(sizing(10_501, limit_cores: 3).short).to eq([ :cores ])
  end

  it "is short by its settings above 3,500 hosts for each web process, when the cores suffice" do
    expect(sizing(3_500, web_processes: 1).short).to eq([])
    expect(sizing(3_501, web_processes: 1).short).to eq([ :settings ])
    expect(sizing(10_000, cores: 2, web_processes: 1).short).to include(:cores).and exclude(:settings)
  end

  it "is short of memory when a test needs more than it may use" do
    needed = sizing(10_000).memory_of_test
    expect(needed).to be_within(1).of((2.5 + (3 * 0.3) + 0.015) * gb)
    expect(sizing(10_000, limit_memory: needed.ceil).short).to eq([])
    expect(sizing(10_000, limit_memory: needed.floor - 1).short).to eq([ :memory ])
    expect(sizing(1_000, memory: 6).memory_of_test).to be < 3 * gb # so no server is short for the sizes built so far
  end

  it "says how large a server would do, in steps of 4 GB" do
    expect(sizing(10_000, memory: 6)).to have_attributes(short: [ :memory ], memory_needed: 8, memory_set_by_hand?: false)
    expect(sizing(20_000).memory_needed).to eq(12)
    expect(sizing(50_000).memory_needed).to eq(16)
  end

  it "needs no more web processes than there are cores, and 8 GB at the most" do
    expect(sizing(50_000, cores: 4).memory_of_test).to be_within(1).of((2.5 + (4 * 0.3) + 0.075) * gb)
    expect(sizing(1_000_000).memory_of_test).to eq(8 * gb)
  end

  it "tells a limit that was set by hand from the deploy's own" do
    expect(sizing(1, memory: 5).memory_set_by_hand?).to be(false) # 3 GB at the least
    expect(sizing(1, memory: 64).memory_set_by_hand?).to be(false) # and 8 at the most
    expect(sizing(1, memory: 32, limit_memory: 4 * gb).memory_set_by_hand?).to be(true)
    odd = 15_983 * 1024**2
    expect(described_class.new(hosts: 1, cores: 4, memory: odd, limit_cores: 3.5, limit_memory: 7_991 * 1024**2, web_processes: 1).memory_set_by_hand?).to be(false)
  end

  it "gives no core count above 50,000 hosts, but how many may stay online" do
    expect(sizing(50_000, cores: 8)).to have_attributes(beyond_any_server?: false, short: include(:cores))
    expect(sizing(50_001, cores: 8)).to have_attributes(beyond_any_server?: true, short: [])
    perhaps = ->(cores, web_processes) { sizing(1_000_000, cores:, web_processes:).perhaps }
    expect([ perhaps.(8, 8), perhaps.(8, 1), perhaps.(2, 2), perhaps.(4, 3), perhaps.(4, 4), perhaps.(16, 16) ]).to eq([ 25_000, 3_000, 5_000, 10_000, 10_000, 50_000 ])
    expect(sizing(1_000_000, limit_cores: 0.25).perhaps).to eq(800)
  end

  RSpec::Matchers.define_negated_matcher :exclude, :include
end
