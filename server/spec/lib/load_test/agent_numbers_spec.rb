require "rails_helper"
require Rails.root.join("lib/load_test/agent_numbers").to_s

# What the simulated agents' requests say about the server (LT-HERD), over a clock of its own.
RSpec.describe LoadTest::AgentNumbers do
  let(:now) { [ 0.0 ] }
  let(:numbers) { described_class.new(clock: -> { now.first }).tap { |numbers| numbers.begin!(0) } }

  # count requests, one a second from the second from on. begun: how long after it was due the agents came to each; took: how
  # long the server took from then.
  def requests(count, from: 0, begun: 0, took: 0.05, answered: true)
    count.times { |i| numbers.over(numbers.begun(from + i, from + i + begun), from + i + begun + took, answered) }
  end

  # Another thread has the turn while the block runs.
  def waiting_for_a_turn(request)
    done = Thread::Queue.new
    holder = Thread.new { numbers.turn(numbers.begun(now.first, now.first)) { done.pop } }
    sleep 0.01 until holder.status == "sleep"
    waiter = Thread.new { numbers.turn(request) { :done } }
    sleep 0.01 until waiter.status == "sleep"
    yield
    done << true
    [ holder, waiter ].each(&:join)
    waiter.value
  end

  it "has nothing to say before the first request is over, or too late" do
    expect(numbers.figures(10)).to eq({})
    numbers.begun(10, 10)
    expect(numbers.figures(12)).to eq({})
  end

  it "counts the last minute, a second" do
    requests(300)
    expect(numbers.figures(300)).to eq(requests_due: 1.0, requests_answered: 1.0, response_ms: 50, own_limit: false, behind: false, agents_seconds: 300)
    expect(numbers.figures(330)).to include(requests_due: 0.5)
    expect(numbers.figures(400)).to eq({})
  end

  it "does not count seconds before the agents started" do
    numbers.begin!(1000)
    requests(10, from: 1000)
    expect(numbers.figures(1010)).to include(requests_due: 1.0, agents_seconds: 10)
  end

  it "gives the time that 95% were answered in, from when each was due" do
    requests(95, begun: 0.1, took: 0.1)
    requests(5, from: 0.5, took: 0.9)
    expect(numbers.figures(60.0)[:response_ms]).to eq(200)
  end

  it "gives no response time when nothing was answered" do
    requests(5, answered: false)
    expect(numbers.figures(5)).to eq(requests_due: 1.0, requests_answered: 0.0, own_limit: false, behind: true, agents_seconds: 5, late_seconds: 5)
  end

  describe "the server fell behind" do
    it "when it took over 2 seconds for over 1%" do
      requests(59)
      expect(numbers.figures(60)).to include(behind: false)
      requests(1, from: 59, took: 2.1)
      expect(numbers.figures(62)).to include(behind: true, own_limit: false, late_seconds: 62)
    end

    it "when some still wait, as soon as it is too late for them" do
      requests(58)
      waiting = numbers.begun(58, 58)
      expect(numbers.figures(60)).to include(behind: false, requests_due: 1.0)
      expect(numbers.figures(60.1)).to include(behind: true, own_limit: false, late_seconds: 61)
      numbers.over(waiting, 68, true)
      expect(numbers.figures(127)).to include(behind: true, late_seconds: 68)
      expect(numbers.figures(128)).to eq({})
    end

    it "and keeps when the last late one was over" do
      requests(1, took: 7.5)
      requests(100, from: 100)
      expect(numbers.figures(200)).to include(behind: false, late_seconds: 8)
    end
  end

  describe "the agents fell behind" do
    it "when they came late to over 1% of the requests, and nothing is said of the server" do
      requests(58)
      requests(2, from: 50, begun: 0.6)
      expect(numbers.figures(60)).to include(own_limit: true, behind: false)
    end

    it "but not for less than 1%" do
      200.times { |i| (i / 4.0).then { |due| numbers.over(numbers.begun(due, i == 7 ? due + 1 : due), due + 1.1, true) } }
      expect(numbers.figures(51)).to include(own_limit: false, behind: false)
    end

    it "and the server too, when it was slow with them" do
      requests(58)
      requests(2, from: 50, begun: 4, took: 2.1)
      expect(numbers.figures(60)).to include(own_limit: true, behind: true)
    end
  end

  describe "a turn" do
    it "counts what was ready before anyone came as the agents', once" do
      request = numbers.begun(0, 0)
      now[0] = 0.5
      numbers.turn(request) { now[0] = 1.0 }
      now[0] = 6.0
      numbers.turn(request, ready: -> { 3.0 }) { now[0] = 6.5 } # the server took the 2 seconds before
      expect(request.agents).to be_within(0.001).of(4.0)
      now[0] = 7.0
      numbers.turn(request, ready: -> { 9.0 }) { nil } # no more than since the last turn
      expect(request.agents).to be_within(0.001).of(4.5)
      numbers.over(request, 7.5, true)
      expect(request.server(7.5)).to be_within(0.001).of(2.5)
    end

    it "is waited for at the agents' cost, already while it goes on, and what follows is the server's" do
      request = numbers.begun(0, 0.1)
      now[0] = 1.0
      expect(waiting_for_a_turn(request) { now[0] = 4.0; expect(numbers.figures(4)).to include(own_limit: true, behind: false) }).to eq(:done)
      expect(request).to have_attributes(agents: be_within(0.001).of(3.1), waits: nil)
      expect(request.server(6.0)).to be_within(0.001).of(2.9)
    end
  end

  # The whole process stands still for these seconds, from the tenth on, and its server does not.
  describe "a pause of the agents" do
    def pause(seconds)
      requests(58)
      late, open_then = Array.new(3) { |i| 58.5 + (i / 10.0) }, Array.new(2) { numbers.begun(58, 58) }
      numbers.tick(58.3)
      numbers.tick(58.4)
      resumed = 58.4 + seconds
      open_then.each { |request| numbers.over(request, resumed + 0.01, true) }
      late.each { |due| numbers.over(numbers.begun(due, resumed + 0.02), resumed + 0.1, true) }
      numbers.tick(resumed + 0.1)
      numbers.figures(resumed + 0.2)
    end

    it "is not the server's, however long, for those that were open and those that came late" do
      [ 4, 13 ].each { |seconds| expect(pause(seconds)).to include(own_limit: true, behind: false) }
    end

    it "does not count twice for one that waits for a turn" do
      request = numbers.begun(0, 0)
      numbers.tick(0)
      waiting_for_a_turn(request) { now[0] = 4.0; numbers.tick(4.0) }
      expect(request.agents).to be_within(0.001).of(4.0)
    end

    it "is only one without a tick for over half a second" do
      request = numbers.begun(0, 0)
      (0..25).each { |i| numbers.tick(i / 2.0 * 0.99) }
      expect(request.agents).to eq(0)
    end
  end

  it "counts the time until the agents begin with a request as theirs" do
    request = numbers.begun(0, 1)
    numbers.late(request, 3)
    numbers.over(request, 3.5, true)
    expect([ request.agents, request.server(3.5) ]).to eq([ 3, 0.5 ])
  end

  # 1,000 hosts at once: 2,000 requests, of which the agents can send 600 a second.
  describe "a burst" do
    def burst(server_a_second)
      2_000.times do |i|
        turn = i / 600.0
        numbers.over(numbers.begun(0, turn), [ turn, i / server_a_second.to_f ].max + 0.02, true)
      end
      numbers.figures(60)
    end

    it "is the agents' limit alone when the server is faster than they are" do
      expect(burst(5_000)).to include(own_limit: true, behind: false, late_seconds: 4)
    end

    it "is the server's too when that takes longer" do
      expect(burst(150)).to include(own_limit: true, behind: true, late_seconds: 14)
    end
  end

  # 1,000 hosts: 22 requests a second, answered in 40 ms, but nothing for these seconds.
  describe "a server that stalls once" do
    def stall(seconds)
      (60 * 22).times { |i| (i / 22.0).then { |due| numbers.over(numbers.begun(due, due), due.between?(20, 20 + seconds) ? 20.04 + seconds : due + 0.04, true) } }
      numbers.figures(60)
    end

    [ 3, 4, 9 ].each do |seconds|
      it "for #{seconds} seconds did not keep up, and it is not the test's own limit" do
        expect(stall(seconds)).to include(own_limit: false, behind: true, late_seconds: 21 + seconds)
      end
    end

    it "for 1.9 seconds answered in time" do
      expect(stall(1.9)).to include(own_limit: false, behind: false)
    end
  end
end
