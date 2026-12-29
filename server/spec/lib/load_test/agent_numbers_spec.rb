require "rails_helper"
require Rails.root.join("lib/load_test/agent_numbers").to_s

# What the simulated agents' requests say about the server (LT-AGENTS), over a clock of its own.
RSpec.describe LoadTest::AgentNumbers do
  let(:numbers) { described_class.new }

  # count requests, one a second from the second from on. late: how long after it was due each was sent; took: how long its answer took.
  def requests(count, from: 0, queued: 0, late: queued, took: 0.05, answered: true)
    count.times { |i| numbers.record(due: from + i, queued: from + i + queued, began: from + i + late, ended: from + i + late + took, answered:) }
  end

  it "has nothing to say before the first request" do
    expect(numbers.figures(10, 0)).to eq({})
  end

  it "counts the last minute, a second" do
    requests(300)
    expect(numbers.figures(300, 0)).to eq(requests_due: 1.0, requests_answered: 1.0, response_ms: 50, own_limit: false, behind: false)
    expect(numbers.figures(330, 0)).to include(requests_due: 0.5)
    expect(numbers.figures(400, 0)).to eq({})
  end

  it "does not count seconds before the first request" do
    requests(10, from: 1000)
    expect(numbers.figures(1010, 0)).to include(requests_due: 1.0)
  end

  it "gives the time that 95% were answered in, from when each was due" do
    requests(95, from: 0.0, late: 0.1, took: 0.1)
    requests(5, from: 0.5, took: 0.9)
    expect(numbers.figures(60.5, 0)[:response_ms]).to eq(200)
  end

  describe "the server fell behind" do
    it "when under 99% were answered within 2 seconds of when they were due" do
      requests(59)
      expect(numbers.figures(60, 0)).to include(behind: false)
      requests(1, from: 59, took: 2.1)
      expect(numbers.figures(62, 0)).to include(behind: true, own_limit: false)
    end

    it "when requests were not answered, or could not be sent because it was slow" do
      requests(58)
      requests(2, from: 50, answered: false)
      expect(numbers.figures(60, 0)).to include(behind: true, own_limit: false, requests_due: 1.0)
      late = described_class.new
      60.times { |i| late.record(due: i, queued: i, began: i + 3, ended: i + 6, answered: true) }
      expect(late.figures(66, 0)).to include(behind: true, own_limit: false)
    end
  end

  it "gives no response time when nothing was answered" do
    requests(5, answered: false)
    expect(numbers.figures(5, 0)).to eq(requests_due: 1.0, requests_answered: 0.0, own_limit: false, behind: true)
  end

  describe "the agents fell behind, and nothing is said of the server" do
    # What is said after a minute in which the agents used this share of a processor.
    def after_a_minute(share, now: 60)
      numbers.figures(now - 60, 5)
      numbers.figures(now - 30, 5 + (15 * share))
      numbers.figures(now, 5 + (60 * share))
    end

    it "when they came to the requests late, and were busy for the whole minute" do
      requests(58)
      requests(2, from: 50, queued: 4)
      expect(after_a_minute(0.8)).to include(own_limit: true, behind: false)
    end

    it "but not when they had time left, or too little of it was seen" do
      requests(58)
      requests(2, from: 50, queued: 4)
      expect(numbers.figures(60, 60)).to include(own_limit: false, behind: true)
      expect(numbers.figures(61, 61)).to include(own_limit: false, behind: true)
    end

    it "nor when they were a little less busy" do
      requests(58)
      requests(2, from: 50, queued: 4)
      expect(after_a_minute(0.79)).to include(own_limit: false, behind: true)
    end

    it "nor for less than 1% of the requests" do
      200.times { |i| numbers.record(due: i / 4.0, queued: i == 7 ? (i / 4.0) + 3 : i / 4.0, began: i / 4.0, ended: (i / 4.0) + 0.1, answered: true) }
      expect(after_a_minute(1.0)).to include(own_limit: false, behind: false)
    end

    it "counts only the last minute of their time" do
      requests(58, from: 60)
      requests(2, from: 110, queued: 4)
      numbers.figures(0, 0)
      numbers.figures(60, 60) # busy until here
      expect(numbers.figures(120, 70)).to include(own_limit: false, behind: true)
    end
  end

  # 1,000 hosts: 21 requests a second for 24 slots. The server answers in 40 ms, but answers nothing for these seconds.
  describe "a server that stalls once" do
    def stall(seconds)
      free = Array.new(24, 0.0)
      (0...(60 * 21)).each do |i|
        due = i / 21.0
        slot = free.index(free.min)
        began = [ due, free[slot] ].max
        ended = began.between?(20, 20 + seconds) ? 20 + seconds + 0.04 : began + 0.04
        free[slot] = ended
        numbers.record(due:, queued: due, began:, ended:, answered: true)
      end
      numbers.figures(0, 0)
      numbers.figures(60, 6)
    end

    [ 3, 4, 9 ].each do |seconds|
      it "for #{seconds} seconds did not keep up, and it is not the test's own limit" do
        expect(stall(seconds)).to include(own_limit: false, behind: true)
      end
    end

    it "for 2 seconds answered in time" do
      expect(stall(2)).to include(own_limit: false, behind: false)
    end
  end
end
