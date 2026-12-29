require "rails_helper"
require Rails.root.join("lib/load_test/busy").to_s

# What was busy all the time in a load test (#660), from made-up processes and once from real ones.
RSpec.describe LoadTest::Busy do
  let(:busy) { described_class.new(web: 10) }
  let(:limit) { "#{Dir.mktmpdir}/cpu.max" }

  before { stub_const("LoadTest::Paths::PROCESSOR_LIMIT", limit) }

  after { FileUtils.rm_rf(File.dirname(limit)) }

  # A minute in which each process used this share of a processor: { id => [ parent, name, share ] }. Those in idle were seen
  # without work once.
  def after_a_minute(processes, idle: [], seconds: 60, every: 2)
    (0..seconds / every).each do |i|
      allow(busy).to receive(:at_work?) { |pid| i != 7 || idle.exclude?(pid) }
      allow(busy).to receive(:processes).and_return(processes.to_h { |pid, (parent, name, share)| [ pid, { parent:, name:, seconds: 5 + (i * every * share) } ] })
      busy.look(i * every)
    end
    busy.busy
  end

  it "is the one web process, which answers itself" do
    expect(after_a_minute({ 10 => [ 1, "puma 8.2.0", 0.71 ], 20 => [ 1, "postgres", 0.5 ] })).to eq("web")
    expect(described_class.new(web: 10).busy).to be_nil
  end

  it "is not one that was seen without work, nor one seldom looked at" do
    web = { 10 => [ 1, "puma 8.2.0", 0.9 ] }
    expect(after_a_minute(web, idle: [ 10 ])).to be_nil
    busy.instance_variable_set(:@looks, [])
    expect(after_a_minute(web, every: 4)).to be_nil
    busy.instance_variable_set(:@looks, [])
    expect(after_a_minute(web, every: 3)).to eq("web")
  end

  it "is each of several, and not when one of them had time left" do
    web = { 10 => [ 1, "puma 8.2.0", 0.0 ], 11 => [ 10, "puma: cluster w", 0.9 ], 12 => [ 10, "puma: cluster w", 0.9 ], 13 => [ 10, "other", 0.0 ] }
    expect(after_a_minute(web, idle: [ 10, 13 ])).to eq("web")
    busy.instance_variable_set(:@looks, [])
    expect(after_a_minute(web, idle: [ 12 ])).to be_nil
  end

  it "says nothing before a whole minute" do
    expect(after_a_minute({ 10 => [ 1, "puma 8.2.0", 1.0 ] }, seconds: 58)).to be_nil
  end

  describe "every core that the test may use" do
    let(:processes) { { 10 => [ 1, "puma 8.2.0", 0.5 ], 20 => [ 1, "postgres", 0.93 ] } }

    it "is told by the container's own limit" do
      File.write(limit, "150000 100000\n")
      expect(after_a_minute(processes)).to eq("cores") # also when the web process was always at work
      File.write(limit, "160000 100000\n")
      busy.instance_variables.each { |name| busy.instance_variable_set(name, name == :@looks ? [] : nil) unless name == :@web }
      expect(after_a_minute(processes)).to eq("web")
    end

    it "is every core of the server when there is no limit, and unknown when nothing says so" do
      expect(after_a_minute(processes, idle: [ 10 ])).to be_nil
      File.write(limit, "max 100000\n")
      allow(Etc).to receive(:nprocessors).and_return(1)
      expect(busy.busy).to eq("cores")
    end
  end

  it "reads the real processes, and does not mind one that ends" do
    pid = Process.spawn("sleep 5")
    sleep 0.2
    expect([ Process.pid, pid ].map { |id| busy.send(:at_work?, id) }).to eq([ true, false ])
    used = busy.send(:processes)
    expect(used.fetch(pid)).to include(parent: Process.pid)
    expect(used.fetch(Process.pid)).to include(seconds: be_positive)
    allow(File).to receive(:read).and_raise(Errno::ENOENT)
    expect(busy.send(:processes).values.sum { |process| process[:seconds] }).to eq(0)
    expect(busy.send(:at_work?, Process.pid)).to be(false)
  ensure
    Process.kill(:KILL, pid)
    Process.wait(pid)
  end
end
