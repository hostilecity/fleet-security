require "rails_helper"
require Rails.root.join("lib/load_test/agent_numbers").to_s

# What the simulated agents' requests say about the server (LT-AGENTS), over a clock of its own.
RSpec.describe LoadTest::AgentNumbers do
  let(:numbers) { described_class.new }

  # count requests, one a second from the second from on. queued: how long after it was due the agents came to each; took: how
  # long its answer took from then.
  def requests(count, from: 0, queued: 0, took: 0.05, answered: true)
    count.times { |i| numbers.over(numbers.queued(from + i, from + i + queued), from + i + queued + took, answered) }
  end

  it "has nothing to say before the first request is over, or too late" do
    expect(numbers.figures(10)).to eq({})
    numbers.queued(10, 10)
    expect(numbers.figures(12)).to eq({})
  end

  it "counts the last minute, a second" do
    requests(300)
    expect(numbers.figures(300)).to eq(requests_due: 1.0, requests_answered: 1.0, response_ms: 50, own_limit: false, behind: false)
    expect(numbers.figures(330)).to include(requests_due: 0.5)
    expect(numbers.figures(400)).to eq({})
  end

  it "does not count seconds before the first request" do
    requests(10, from: 1000)
    expect(numbers.figures(1010)).to include(requests_due: 1.0)
  end

  it "gives the time that 95% were answered in, from when each was due" do
    requests(95, queued: 0.1, took: 0.1)
    requests(5, from: 0.5, took: 0.9)
    expect(numbers.figures(60.0)[:response_ms]).to eq(200)
  end

  it "gives no response time when nothing was answered" do
    requests(5, answered: false)
    expect(numbers.figures(5)).to eq(requests_due: 1.0, requests_answered: 0.0, own_limit: false, behind: true)
  end

  describe "the server fell behind" do
    it "when under 99% were answered within 2 seconds of when the agents came to them" do
      requests(59)
      expect(numbers.figures(60)).to include(behind: false)
      requests(1, from: 59, took: 2.1)
      expect(numbers.figures(62)).to include(behind: true, own_limit: false)
    end

    it "when requests were not answered" do
      requests(58)
      requests(2, from: 50, answered: false)
      expect(numbers.figures(60)).to include(behind: true, own_limit: false, requests_due: 1.0)
    end

    it "when some still wait, as soon as it is too late for them" do
      requests(58)
      waiting = numbers.queued(58, 58)
      expect(numbers.figures(60)).to include(behind: false, requests_due: 1.0, requests_answered: 1.0)
      expect(numbers.figures(60.1)).to include(behind: true, own_limit: false)
      numbers.over(waiting, 68, true)
      expect(numbers.figures(127)).to include(behind: true)
      expect(numbers.figures(128)).to eq({})
    end
  end

  describe "the agents fell behind" do
    it "when they came late to over 1% of the requests, and nothing is said of the server" do
      requests(58)
      requests(2, from: 50, queued: 0.6)
      expect(numbers.figures(60)).to include(own_limit: true, behind: false)
    end

    it "but not for less than 1% of them" do
      200.times { |i| (i / 4.0).then { |due| numbers.over(numbers.queued(due, i == 7 ? due + 1 : due), due + 1.1, true) } }
      expect(numbers.figures(51)).to include(own_limit: false, behind: false)
    end

    it "and the server too, when it was slow with them" do
      requests(58)
      requests(2, from: 50, queued: 4, took: 2.1)
      expect(numbers.figures(60)).to include(own_limit: true, behind: true)
    end
  end

  # 1,000 hosts: 21 requests a second for 24 slots, each answered in 40 ms, but for these seconds the server answers nothing, or
  # the agents do nothing. In the end, or while it goes on.
  describe "one stall" do
    def stall(server: 0, agents: 0, now: 60)
      free = Array.new(24, 0.0)
      (0...(60 * 21)).each do |i|
        due = i / 21.0
        queued = due.between?(20, 20 + agents) ? 20.0 + agents : due
        slot = free.index(free.min)
        began = [ queued, free[slot] ].max
        free[slot] = began.between?(20, 20 + server) ? 20 + server + 0.04 : began + 0.04
        next if queued > now

        request = numbers.queued(due, queued)
        numbers.over(request, free[slot], true) if free[slot] <= now
      end
      numbers.figures(now)
    end

    [ 3, 4, 9 ].each do |seconds|
      it "of the server for #{seconds} seconds is not the test's own limit" do
        expect(stall(server: seconds)).to include(own_limit: false, behind: true)
      end
    end

    it "of the server is seen within 3 seconds, long before the first request gives up" do
      expect(stall(server: 9, now: 22)).to include(behind: false)
      expect(stall(server: 9, now: 23)).to include(own_limit: false, behind: true)
    end

    it "of the server for 1.9 seconds is in time" do
      expect(stall(server: 1.9)).to include(own_limit: false, behind: false)
    end

    it "of the agents is not the server's" do
      expect(stall(agents: 4)).to include(own_limit: true, behind: false)
    end
  end
end
