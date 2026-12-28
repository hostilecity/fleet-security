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
    expect(numbers.figures(10)).to eq({})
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
    requests(95, from: 0.0, late: 0.1, took: 0.1)
    requests(5, from: 0.5, took: 0.9)
    expect(numbers.figures(60.5)[:response_ms]).to eq(200)
  end

  describe "the server fell behind" do
    it "when under 99% were answered within 2 seconds of when they were due" do
      requests(59)
      expect(numbers.figures(60)).to include(behind: false)
      requests(1, from: 59, took: 2.1)
      expect(numbers.figures(62)).to include(behind: true, own_limit: false)
    end

    it "when requests were not answered, or could not be sent because it was slow" do
      requests(58)
      requests(2, from: 50, answered: false)
      expect(numbers.figures(60)).to include(behind: true, own_limit: false, requests_due: 1.0)
      late = described_class.new
      60.times { |i| late.record(due: i, queued: i, began: i + 3, ended: i + 6, answered: true) }
      expect(late.figures(66)).to include(behind: true, own_limit: false)
    end
  end

  describe "the agents fell behind, and nothing is said of the server" do
    it "when they came to the requests late" do
      requests(58)
      requests(2, from: 50, queued: 4)
      expect(numbers.figures(60)).to include(own_limit: true, behind: false)
    end

    it "when every slot was taken while the answers were quick" do
      requests(50, late: 0.6, took: 0.4)
      expect(numbers.figures(51)).to include(own_limit: true, behind: false)
    end

    it "but not for less than 1% of them" do
      200.times { |i| numbers.record(due: i / 4.0, queued: i == 7 ? (i / 4.0) + 3 : i / 4.0, began: i / 4.0, ended: (i / 4.0) + 0.1, answered: true) }
      expect(numbers.figures(51)).to include(own_limit: false, behind: false)
    end
  end
end
