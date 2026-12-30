require "rails_helper"
require Rails.root.join("lib/load_test/agent_client").to_s
require Rails.root.join("lib/load_test/agent_loop").to_s

# When a simulated agent sends (LT-HERD): what the real agent's code does.
RSpec.describe LoadTest::AgentLoop do
  let(:agent) { Rails.root.join("../agent/src") }

  def agent_loop(kind = "heartbeat", number: 1, seed: 7, interval: 60, together: false, changes: 0) = described_class.new(kind:, number:, seed:, interval:, now: 1000.0, together:, changes:)
  def answer(status, code: nil, retry_after: nil) = LoadTest::AgentClient::Answer.new(status:, headers: { "retry-after" => retry_after }.compact, body: { error: { code: } }.to_json)
  def dues(kind, count: 2_000, **options) = (1..count).map { |number| agent_loop(kind, number:, **options).due - 1000 }

  it "takes its numbers from the agent's own code" do
    retries, reports = agent.join("retry.rs").read, agent.join("report/mod.rs").read
    expect(retries).to include("base: Duration::from_secs(#{described_class::BASE})", "cap: Duration::from_secs(5 * 60)", "floor: Duration::from_secs(#{described_class::FLOOR})", "long: Duration::from_secs(30 * 60)",
                               "RATE_LIMITED_MAX: Duration = Duration::from_secs(15 * 60)", "OVERLOADED_MAX: Duration = Duration::from_secs(15 * 60)")
    expect(reports).to include("INVENTORY_SPLAY: Duration = Duration::from_secs(60)", "REPORT_SPLAY: Duration = Duration::from_secs(10 * 60)", "POLL_SPLAY: Duration = INVENTORY_SPLAY", "splay(POLL_SPLAY, poll, rng)", "let spread = (interval / 10)")
    client = agent.join("client.rs").read
    expect(client).to include("CONNECT_TIMEOUT: Duration = Duration::from_secs(#{LoadTest::AgentClient::CONNECT_SECONDS})", "REQUEST_TIMEOUT: Duration = Duration::from_secs(#{LoadTest::AgentClient::REQUEST_SECONDS})")
    # The published first values of SplitMix64 for the seed 1234567.
    expect(LoadTest::SplitMix64.new(1_234_567).then { |random| Array.new(3) { random.next_u64 } }).to eq([ 6_457_827_717_110_365_317, 3_203_168_211_198_807_973, 9_817_491_932_198_370_423 ])
  end

  it "has a phase of its own when the agents have run for long, anywhere in its interval" do
    { "heartbeat" => 60, "poll" => 300, "inventory" => 900, "config" => 21_600 }.each do |kind, interval|
      first = dues(kind, interval:)
      expect(first).to all(be_between(0, interval))
      expect(first.sum / first.size).to be_within(interval * 0.03).of(interval / 2.0)
      expect(first.map { |due| (due * 10 / interval).floor }.tally.values.minmax).to match([ be > 130, be < 280 ]) # by chance, not evenly
    end
  end

  it "is the same again from the same seed, and another from another" do
    expect(dues("heartbeat")).to eq(dues("heartbeat"))
    expect(dues("heartbeat")).not_to eq(dues("heartbeat", seed: 8))
    expect(dues("config", interval: 600)).not_to eq(dues("packages", interval: 600))
  end

  it "starts at once after a power cut, with the polls and reports spread as the agent spreads them" do
    expect(dues("heartbeat", together: true)).to all(eq(0))
    # A poll interval that the server set is forgotten in a restart, so a short one does not shorten the wait.
    [ 300, 10 ].each { |interval| expect(dues("poll", interval:, together: true).minmax).to match([ be < 1, be_between(59, 60) ]) }
    expect(dues("inventory", interval: 900, together: true).minmax).to match([ be < 1, be_between(59, 60) ])
    expect(dues("packages", interval: 21_600, together: true).minmax).to match([ be < 5, be_between(595, 600) ])
    expect(dues("config", interval: 300, together: true).max).to be_between(295, 300)
  end

  it "waits an interval less up to a tenth after an answer, and the poller from the beginning of its poll" do
    waits = (1..500).map { |number| agent_loop(number:).then { |one| one.over(answer(200), 2000.0) - 2000 } }
    expect(waits.minmax).to match([ be_between(54, 54.2), be_between(59.8, 60) ])
    expect(agent_loop.over(answer(200), 2009.0, began: 2000.0)).to be > 2060
    # However long each answer took. So the agent's code has it.
    polls = [ 0, 9 ].map { |took| (1..500).map { |number| agent_loop("poll", number:, interval: 300).over(answer(200), 2000.0 + took, began: 2000.0) } }
    expect(polls.first).to eq(polls.last)
    expect(polls.first.minmax).to match([ be_between(2270, 2271), be_between(2299, 2300) ])
    poller = agent.join("tasks/poller.rs").read
    # A back-off counts from there too, but the poller sleeps for up to 5 seconds of it before it looks again.
    retries = ->(took, failures = 1) { (1..200).map { |number| agent_loop("poll", number:).then { |one| failures.times.map { one.over(LoadTest::AgentClient::NONE, 2000.0 + took, began: 2000.0) }.last } }.minmax }
    expect(retries.call(0)).to match([ be_between(2001, 2001.1), be_between(2004.9, 2005) ])
    expect(retries.call(30)).to match([ be_between(2031, 2031.1), be_between(2034.9, 2035) ])
    expect(retries.call(30, 5)).to match([ be_between(2031, 2036), be_between(2075, 2080) ])
    expect(poller).to include("HINT_CHECK: Duration = Duration::from_secs(#{described_class::POLLER_LOOKS})", "HINT_CHECK.min(")
    expect(poller).to include("self.poll_once(api, now, wall);", "None => self.next_poll = Some(self.after_interval(now))", "now + jittered(self.interval(), &mut self.rng)", "self.failed(now, &error);")
  end

  describe "without an answer" do
    # The longest and the shortest wait after each of so many failures in a row.
    def waits(failures, kind: "heartbeat", with: LoadTest::AgentClient::NONE)
      loops = (1..400).map { |number| agent_loop(kind, number:) }
      Array.new(failures) { loops.map { |one| one.over(with, 2000.0) - 2000 }.minmax }
    end

    it "tries again at random within 5 seconds, then 10, and so on to 5 minutes, and never within one" do
      [ 5, 10, 20, 40, 80, 160, 300, 300 ].zip(waits(8)).each do |longest, (least, most)|
        expect(least).to be_between(1, 1 + (longest * 0.03))
        expect(most).to be_between(longest * 0.97, longest)
      end
      one = agent_loop
      3.times { one.over(answer(500), 2000.0) }
      one.over(answer(200), 2000.0)
      expect(one.over(answer(500), 2000.0)).to be <= 2005
    end

    it "waits about half an hour when it is refused for good" do
      [ 401, 403, 426 ].each { |status| expect(waits(1, with: answer(status)).first).to match([ be_between(1620, 1625), be_between(1795, 1800) ]) }
    end

    it "waits as long as the server's own limits ask for, and a little more" do
      expect(waits(1, with: answer(429, code: "rate_limited", retry_after: "60")).first).to match([ be_between(60, 60.1), be_between(65.9, 66) ])
      expect(waits(1, with: answer(429, code: "rate_limited", retry_after: "86400")).first.last).to be_between(959, 960)
      # A proxy's, or an unreadable one, is an ordinary failure.
      [ answer(429, code: "other", retry_after: "60"), answer(429, code: "rate_limited"), answer(429, code: "rate_limited", retry_after: "soon"),
        LoadTest::AgentClient::Answer.new(status: 429, headers: { "retry-after" => "60" }, body: "<html>"), LoadTest::AgentClient::Answer.new(status: 429, headers: { "retry-after" => "60" }, body: "[]") ].each do |other|
        expect(waits(1, with: other).first.last).to be <= 5
      end
    end

    it "waits for a server that sheds load only with a report" do
      shed = answer(503, code: "overloaded", retry_after: "30")
      expect(waits(1, kind: "inventory", with: shed).first).to match([ be_between(30, 30.1), be_between(32.9, 33) ])
      expect(waits(1, with: shed).first.last).to be <= 5
    end
  end

  describe "a report" do
    it "is sent again as it was until it is an interval old" do
      one = agent_loop("inventory", interval: 900)
      expect(one.report(1000.0) { "first" }).to eq("first")
      one.over(answer(500), 1000.0)
      expect(one.report(1899.0) { "second" }).to eq("first")
      expect(one.report(1900.0) { "second" }).to eq("second")
      one.over(answer(200), 1901.0)
      expect(one.report(1902.0) { "third" }).to eq("third")
    end

    it "has something new as often as asked" do
      one = agent_loop("inventory", changes: 0.25)
      2_000.times { |i| one.report(1000.0 + (i * 60)) { "x" } }
      expect(one.generation).to be_between(430, 570)
      never = agent_loop("inventory")
      never.report(1000.0) { "x" }
      expect(never.generation).to eq(0)
    end
  end
end
