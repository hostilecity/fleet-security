require "rails_helper"
require "timeout"
require Rails.root.join("lib/load_test/watchdog").to_s

# What ends a load test when its supervisor hangs (FR-S.8, AC-5.2, AC-5.4). In its container: Deploy CI.
RSpec.describe LoadTest::Watchdog do
  let(:pipe) { IO.pipe }

  after { pipe.each { |io| io.close unless io.closed? } }

  # A supervisor of its own, in a process of its own, which starts a child as a test does. Returns what it printed and its status.
  def supervisor(turns)
    script = <<~RUBY
      require #{Rails.root.join("lib/load_test/watchdog").to_s.inspect}
      watchdog = LoadTest::Watchdog.start(limit: 1)
      child = spawn("sleep", "60")
      puts child
      $stdout.flush
      #{turns}
    RUBY
    output, status = Timeout.timeout(20) { Open3.capture2(RbConfig.ruby, "-e", script) }
    [ output.lines.map(&:to_i), status ]
  end

  def gone?(pid)
    File.read("/proc/#{pid}/stat").match?(/\) Z/)
  rescue Errno::ENOENT, Errno::ESRCH
    true
  end

  it "kills a supervisor that no longer comes round, and what it started, however it hangs" do
    (child,), status = supervisor("trap(:TERM) {}; 3.times { watchdog.beat; sleep 0.5 }; sleep")
    expect(status.termsig).to eq(Signal.list["KILL"])
    Timeout.timeout(5) { sleep 0.05 until gone?(child) }
  end

  it "leaves one alone that does" do
    (child,), status = supervisor("6.times { watchdog.beat; sleep 0.4 }; Process.kill(:KILL, child); puts 7")
    expect(status).to be_success
    expect(child).to be_positive
  end

  it "kills its own group only, when no beat came in time" do
    allow(Process).to receive(:kill)
    pipe.last.write(".")
    described_class.watch(pipe.first, 0.05)
    expect(Process).to have_received(:kill).once.with(:KILL, -Process.getpgrp)
  end

  it "is done when the supervisor is gone" do
    allow(Process).to receive(:kill)
    pipe.last.close
    expect(described_class.watch(pipe.first, 5)).to be_nil
    expect(Process).not_to have_received(:kill)
  end

  it "watches from a process of its own, in a new group, and a beat nobody reads ends the supervisor" do
    allow(IO).to receive(:pipe).and_return(pipe)
    allow(Process).to receive(:setpgrp)
    watched = nil
    allow(described_class).to receive(:watch) { |reader, limit| watched = [ reader, limit ] }
    allow(described_class).to receive(:fork) { |&block| pipe.last.dup.then { |kept| block.call; pipe[1] = kept } }
    described_class.start
    expect(watched).to eq([ pipe.first, 30 ])
    expect(Process).to have_received(:setpgrp)
    expect { described_class.new(pipe.last).beat }.to raise_error(Errno::EPIPE)
  end
end
