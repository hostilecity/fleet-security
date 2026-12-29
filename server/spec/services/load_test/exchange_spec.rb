require "rails_helper"

# What a check-in does to a test, and what the container is told (FR-S.8).
RSpec.describe LoadTest::Exchange do
  describe "what the agents measured" do
    let(:run) { load_test_run(state: "running", running_at: Time.current, instance: "0123456789ab", boot: "00000000000000aa") }

    before { allow(LoadTest::RealServer).to receive_messages(failing: [], gone_offline_since: 0) }

    def measured(online, **more)
      exchange(run, state: "running", hosts_online: online, requests_due: 6.0, requests_answered: 5.9, response_ms: 48, own_limit: false, behind: false, agents_seconds: 90, **more)
      run.reload
    end

    it "is kept, with the fewest hosts online since the first time that all were" do
      freeze_time
      expect(measured(120)).to have_attributes(hosts_online: 120, requests_due: 6.0, requests_answered: 5.9, response_ms: 48, all_online_at: nil, lowest_online: nil)
      expect(measured(300)).to have_attributes(all_online_at: Time.current, lowest_online: 300, not_kept_up?: false)
      expect(measured(290)).to have_attributes(lowest_online: 290, not_kept_up?: true)
      expect(measured(300)).to have_attributes(hosts_online: 300, lowest_online: 290, not_kept_up?: true)
    end

    it "says how the server copes only from a minute after all were online, and then for good" do
      freeze_time
      measured(300, behind: true, own_limit: true)
      travel 60.seconds
      expect(measured(300, behind: true, own_limit: true)).to have_attributes(fell_behind: false, own_limit: false, judged?: false)
      travel 1.second
      expect(measured(300, behind: true)).to have_attributes(fell_behind: true, own_limit: false, judged?: true)
      expect(measured(300, own_limit: true)).to have_attributes(fell_behind: true, own_limit: true)
      expect(measured(300)).to have_attributes(fell_behind: true, own_limit: true, not_kept_up?: true)
    end

    # So many seconds of check-ins, each with every host online and nothing late.
    def good_for(seconds)
      (seconds / 20).times do
        travel 20.seconds
        measured(300)
      end
    end

    it "says that all stayed online only after 4 measured minutes of it, and an end as asked" do
      freeze_time
      measured(300)
      good_for(220)
      travel 19.seconds
      expect(measured(300).tap { |run| run.end_reason = "operator" }).to have_attributes(judged?: true, held?: false, kept_all?: false)
      travel 1.second
      # Without the agents' figures or the hosts online, nothing was measured.
      exchange(run, state: "running", hosts_online: 300)
      exchange(run, state: "running", requests_due: 6.0, requests_answered: 6.0, own_limit: false, behind: false, agents_seconds: 90)
      expect(run.reload.held?).to be(false)
      expect(measured(300).held?).to be(true)
      { "operator" => true, "time" => true, "slow" => false, "process" => false, "interrupted" => false, "deploy" => false }.each do |reason, kept|
        run.end_reason = reason
        expect(run.kept_all?).to be(kept), reason
      end
      run.assign_attributes(end_reason: "time", own_limit: true)
      expect(run).to have_attributes(kept_all?: false, not_kept_up?: false)
    end

    it "measures those minutes without a break, and until the end" do
      freeze_time
      measured(300)
      good_for(300)
      travel 30.seconds # as long as a check-in may be missing
      expect(measured(300).held?).to be(true)
      travel 31.seconds
      expect(run.held?).to be(false)
      expect(measured(300)).to have_attributes(judged?: true, held?: false)
      good_for(220)
      expect(run.held?).to be(false)
      good_for(20)
      expect(run.held?).to be(true)
      run.stop!("operator")
      travel 1.day
      expect(run.kept_all?).to be(true)
      run.ended_at += 31.seconds
      expect(run.kept_all?).to be(false)
    end

    it "does not say so when the server stalled just before the end" do
      freeze_time
      measured(300)
      good_for(260)
      travel 5.seconds
      measured(300, behind: true)
      run.stop!("operator")
      expect(run).to have_attributes(kept_all?: false, not_kept_up?: true)
    end

    it "says that the server did not keep up when hosts are missing a minute after each should have sent a heartbeat" do
      freeze_time
      Setting.create!(key: "agent.heartbeat_seconds", value: 300)
      expect(measured(140, behind: true)).to have_attributes(online_due_at: 6.minutes.from_now, fell_behind: false)
      Setting.find_by!(key: "agent.heartbeat_seconds").update!(value: 60) # the agents keep to the one they began with
      travel 6.minutes
      expect(measured(250, behind: true)).to have_attributes(late?: false, fell_behind: false, not_kept_up?: false)
      travel 1.second
      expect(measured(250)).to have_attributes(late?: true, fell_behind: false, not_kept_up?: true)
      expect(measured(250, own_limit: true)).to have_attributes(own_limit: true, not_kept_up?: false)
      expect(measured(250, behind: true)).to have_attributes(fell_behind: true, not_kept_up?: true, judged?: false)
    end

    it "keeps the most hosts online, and what was busy when the server first fell behind" do
      freeze_time
      measured(120, busy: "web")
      travel 121.seconds
      expect(measured(200, busy: "web")).to have_attributes(highest_online: 200, gave_out: nil)
      expect(measured(180, behind: true)).to have_attributes(highest_online: 200, gave_out: nil, fell_behind: true)
      expect(measured(170, behind: true, busy: "web")).to have_attributes(gave_out: "web")
      expect(measured(170, behind: true, busy: "cores")).to have_attributes(highest_online: 200, hosts_online: 170, gave_out: "web")
    end

    it "keeps no figure that the last minute did not have" do
      exchange(run, state: "running", hosts_online: 300, requests_due: 6.0, requests_answered: 6.0, response_ms: 48, own_limit: false, behind: false, agents_seconds: 90)
      exchange(run, state: "running", hosts_online: 300, requests_due: 6.0, requests_answered: 0.0, own_limit: false, behind: true, agents_seconds: 90)
      expect(run.reload).to have_attributes(requests_due: 6.0, requests_answered: 0.0, response_ms: nil)
      exchange(run, state: "running", hosts_online: 300)
      expect(run.reload).to have_attributes(hosts_online: 300, requests_due: nil, requests_answered: nil)
    end

    describe "when every host came at once" do
      before do
        freeze_time
        run.update!(arrival: "together")
      end

      # So long after the agents started.
      def after(seconds, online: 300, **more)
        travel_to(run.created_at + seconds)
        measured(online, agents_seconds: seconds, **more)
      end

      it "is how long the server took until all were online and a whole minute was answered in time, and then the rest as ever" do
        expect(after(4, online: 120, behind: true, late_seconds: 4)).to have_attributes(caught_up_seconds: nil, catching_up?: true, judged?: false)
        (20..100).step(20) { |seconds| expect(after(seconds, behind: true, late_seconds: 48)).to have_attributes(caught_up_seconds: nil, not_kept_up?: false, judged?: false) }
        expect(after(109, late_seconds: 48)).to have_attributes(caught_up_seconds: 48, catching_up?: false, fell_behind: false, judged?: true, held?: false)
        (129..329).step(20) { |seconds| after(seconds, late_seconds: 48) }
        expect(after(348, late_seconds: 48).held?).to be(false)
        expect(after(349, late_seconds: 48).tap { |run| run.end_reason = "time" }).to have_attributes(held?: true, kept_all?: true)
        expect(after(360, behind: true, late_seconds: 360)).to have_attributes(caught_up_seconds: 48, fell_behind: true, not_kept_up?: true)
      end

      it "waits for the first whole minute, and counts until the last host was online" do
        after(3)
        expect(after(59).caught_up_seconds).to be_nil
        expect(after(60).caught_up_seconds).to eq(3)
      end

      it "is not known with hosts missing, however good the answers are" do
        after(15)
        expect(after(80, online: 299).caught_up_seconds).to be_nil
        expect(after(90).caught_up_seconds).to eq(15)
      end

      it "is the test's own limit, and not the server's, when only the agents are late" do
        after(3)
        expect(after(60, own_limit: true)).to have_attributes(caught_up_seconds: nil, own_limit: true)
        expect(after(600, own_limit: true)).to have_attributes(own_limit: true, not_kept_up?: false, catching_up?: true)
        expect(after(620, own_limit: true, behind: true).not_kept_up?).to be(true)
        # What was seen of the server stays, though only the agents are late now.
        expect(after(640, own_limit: true, busy: "cores")).to have_attributes(fell_behind: true, not_kept_up?: true, gave_out: nil)
        expect(after(660, behind: true, busy: "web").gave_out).to eq("web")
        # Not for good: it caught up in the end.
        expect(after(700, late_seconds: 625)).to have_attributes(caught_up_seconds: 625, own_limit: false, fell_behind: false, gave_out: nil, not_kept_up?: false)
      end

      it "does not hold against the server what it was late with in the time it has for it" do
        after(3)
        expect(after(119, behind: true, own_limit: true)).to have_attributes(fell_behind: false, own_limit: false, not_kept_up?: false)
        expect(after(122, own_limit: true)).to have_attributes(fell_behind: false, own_limit: true, not_kept_up?: false)
      end

      it "did not keep up when it has not caught up two minutes later" do
        after(3)
        expect(after(120, behind: true).not_kept_up?).to be(false)
        expect(after(121, behind: true).not_kept_up?).to be(true)
        run.update!(state: "stopping", end_reason: "operator", ended_at: Time.current)
        travel 1.day
        expect(run.reload.not_kept_up?).to be(true)
        run.ended_at -= 2.seconds
        expect(run.not_kept_up?).to be(false)
      end
    end

    it "is not taken for a test whose hosts stay offline" do
      run.update!(arrival: "offline")
      expect(measured(300, behind: true)).to have_attributes(hosts_online: nil, requests_due: nil, not_kept_up?: false)
      expect(exchange(run, state: "running")[:run]).to include(arrival: "offline")
    end

    it "is not touched any more once the test ends, by a check-in without numbers, or during the set-up" do
      other = load_test_run(state: "finished", end_reason: "operator", ended_at: Time.current)
      other.measured(hosts_online: 300)
      expect(other.hosts_online).to be_nil
      measured(300)
      exchange(run, state: "running")
      expect(run.reload).to have_attributes(lowest_online: 300, requests_due: 6.0)
      run.stop!("operator")
      expect(measured(10)).to have_attributes(hosts_online: 300, lowest_online: 300)
    end
  end

  let(:stops) { AuditEntry.where(action: "load_test.stopped") }

  before { allow(LoadTest::RealServer).to receive(:failing).and_return([]) }

  def told(run) = { command: "run", run: { id: run.id, hosts: 300, data: "realistic", minutes: 60, arrival: "gradual", seed: run.seed } }

  it "waits when there is no test, and ends one the app does not know" do
    expect(exchange).to eq(command: "wait")
    expect(described_class.call(load_test_report(state: "running", run: 999, hosts_done: 1, disk_used_bytes: 1).stringify_keys)).to eq(command: "wait")
    other = load_test_run
    expect(described_class.call(load_test_report(state: "running", run: other.id + 1, hosts_done: 1, disk_used_bytes: 1).stringify_keys)).to eq(command: "wait")
    expect(other.reload.state).to eq("requested")
  end

  it "tells a requested test, then follows what the container says" do
    run = load_test_run
    expect(exchange).to eq(told(run))
    expect(run.reload.state).to eq("requested")
    expect(exchange(run)).to eq(told(run))
    expect(run.reload).to have_attributes(state: "setting_up", hosts_done: 10, disk_used_bytes: 1.gigabyte, instance: "0123456789ab", running_at: nil)
    exchange(run, state: "running", hosts_done: 300)
    started = run.reload.running_at
    expect(run).to have_attributes(state: "running", hosts_done: 300, running_at: be_within(5.seconds).of(Time.current))
    travel(1.minute) { exchange(run, state: "running") }
    expect(run.reload.running_at).to eq(started)
  end

  it "never starts one requested over a minute ago" do
    run = load_test_run(created_at: 61.seconds.ago)
    expect(exchange).to eq(command: "wait")
    expect(run.reload).to have_attributes(state: "finished", end_reason: "interrupted")
    recent = load_test_run(created_at: 59.seconds.ago)
    expect(exchange).to eq(told(recent))
  end

  it "tells the container to stop, and is done when it has started afresh" do
    run = load_test_run
    exchange(run)
    run.reload.stop!("operator", by: load_test_operator)
    2.times { expect(exchange(run)).to eq(command: "stop", reason: "operator") }
    expect(run.reload.state).to eq("stopping") # not setting_up again
    expect(exchange).to eq(command: "wait")
    expect(run.reload).to have_attributes(state: "finished", end_reason: "operator", stopped_by: load_test_operator)
    expect(stops.sole).to have_attributes(actor_type: "operator", actor_id: load_test_operator.id, target_id: run.id, changeset: { "reason" => "operator" })
  end

  it "stops one that was never begun without telling the container of it" do
    run = load_test_run
    run.stop!("operator", by: load_test_operator)
    expect(exchange).to eq(command: "wait")
    expect(run.reload.state).to eq("finished")
  end

  it "keeps how the container ended it, from its last check-in or the first of the next" do
    [ true, false ].each do |in_time|
      run = load_test_run(created_at: 30.seconds.ago)
      exchange(run)
      ended = { run: run.id, reason: "disk", at: 5.seconds.ago.to_i, figure: 9.gigabytes, hosts_done: 40, disk_used_bytes: 2.gigabytes }
      if in_time
        expect(exchange(run, ended:)).to eq(command: "stop", reason: "disk")
        expect(run.reload.state).to eq("stopping")
      end
      exchange(ended:)
      expect(run.reload).to have_attributes(state: "finished", end_reason: "disk", end_figure: 9.gigabytes, hosts_done: 40, disk_used_bytes: 2.gigabytes, ended_at: be_within(2.seconds).of(5.seconds.ago))
    end
    expect(stops.pluck(:actor_type)).to eq(%w[system system])
  end

  it "takes no reason from the container that is the app's to give" do
    run = load_test_run
    exchange(run)
    %w[operator hosts_offline jobs].each { |reason| expect(exchange(run, ended: { run: run.id, reason:, at: 1 })[:command]).to eq("run") }
    expect(run.reload.end_reason).to be_nil
  end

  it "takes no time before the test began" do
    run = load_test_run
    exchange(run, ended: { run: run.id, reason: "slow", at: 0 })
    expect(run.reload.ended_at).to eq(run.created_at)
  end

  it "ignores the result of another test, and a time in the future" do
    run = load_test_run
    exchange(run)
    exchange(run, ended: { run: run.id - 1, reason: "disk", at: 0 })
    expect(run.reload.end_reason).to be_nil
    exchange(run, ended: { run: run.id, reason: "time", at: 1.day.from_now.to_i })
    expect(run.reload.ended_at).to be_within(5.seconds).of(Time.current)
  end

  it "gives a test to one start of the supervisor only: a second never gets it, whatever became of the first" do
    run = load_test_run
    2.times { expect(exchange).to eq(told(run)) } # the first answer may have been lost
    expect(exchange(boot: "00000000000000bb")).to eq(command: "wait")
    expect(run.reload).to have_attributes(state: "finished", end_reason: "interrupted")
    other = load_test_run
    expect(exchange).to eq(told(other))
    expect(exchange(boot: "00000000000000cc", instance: "ba9876543210")).to eq(command: "wait")
    expect(other.reload).to have_attributes(state: "finished", end_reason: "deploy")
  end

  it "is not finished while something of it is left" do
    run = load_test_run
    exchange(run)
    2.times { expect(exchange(state: "leftover", left_bytes: 1.gigabyte)).to eq(command: "wait") }
    expect(run.reload).to have_attributes(state: "stopping", end_reason: "interrupted")
    exchange(state: "network", left_bytes: 1.gigabyte)
    expect(run.reload.state).to eq("stopping")
    exchange
    expect(run.reload.state).to eq("finished")
    expect(stops.count).to eq(1)
  end

  it "does not take a restored backup for a deploy" do
    run = load_test_run
    exchange
    exchange(run)
    travel(61.minutes) { exchange(run) } # a long test is heard from all the time
    travel(2.hours) { exchange(instance: "ba9876543210") }
    expect(run.reload.end_reason).to eq("deploy")
    old = load_test_run
    exchange
    travel(4.hours) { exchange(instance: "ba9876543210") }
    expect(old.reload.end_reason).to eq("interrupted")
  end

  it "tells a restart from a deploy, which makes a new container" do
    { "0123456789ab" => "interrupted", "ba9876543210" => "deploy" }.each do |instance, reason|
      run = load_test_run
      exchange
      exchange(run)
      exchange(instance:, boot: "00000000000000bb")
      expect(run.reload).to have_attributes(state: "finished", end_reason: reason)
    end
  end

  # AC-5.4, the rules the app watches.
  describe "the real server" do
    before { allow(LoadTest::RealServer).to receive(:failing).and_call_original }

    it "ends a test when a check fails that did not at the start" do
      LoadTest::RealServer::CHECKS.each do |reason, check|
        allow(HealthController).to receive(:passes?) { |name| name != check }
        before = load_test_run(failing_at_start: [ reason ])
        exchange(before)
        expect(before.reload.end_reason).to be_nil
        before.stop!("operator")
        exchange
        run = load_test_run
        expect(exchange(run)).to eq(command: "stop", reason:)
        expect(run.reload).to have_attributes(end_reason: reason, state: "stopping")
        exchange
      end
    end

    it "asks /health's own checks" do
      allow(JobHealth).to receive(:liveness_recent?).and_return(false)
      allow(CableHealth).to receive(:listening?).and_return(true)
      expect(LoadTest::RealServer.failing).to eq([ "jobs" ])
      allow(CableHealth).to receive(:listening?).and_return(false)
      expect(LoadTest::RealServer.failing).to eq(%w[jobs live_updates])
    end

    def host_that_went(status, at: Time.current, state: "active")
      host = create_host
      Host.where(id: host.id).update_all(enrollment_state: state)
      HostLiveness.create!(host:, liveness_status: status, last_seen_at: at)
      HostStatusEvent.create!(host:, from_status: "online", to_status: "stale", reason: "evaluation", occurred_at: at)
      host
    end

    def create_host = Host.create!(name: "vm-#{SecureRandom.hex(4)}", hostname: "vm-#{SecureRandom.hex(4)}.example.lan")

    it "ends a test when 2 real hosts are gone, not for one, and not for those that are back, retired, or were gone before" do
      allow(LoadTest::RealServer).to receive(:failing).and_return([])
      run = load_test_run(online_at_start: 14, created_at: 10.seconds.ago)
      host_that_went("stale")
      host_that_went("online")
      host_that_went("offline", state: "retired")
      host_that_went("offline", at: 1.hour.ago)
      expect(exchange(run)[:command]).to eq("run")
      late = host_that_went("offline") # it was not online at the start
      HostStatusEvent.create!(host: late, from_status: "stale", to_status: "online", reason: "heartbeat", occurred_at: 1.second.ago)
      expect(exchange(run)[:command]).to eq("run")
      expect(LoadTest::RealServer.gone_offline_since(run.created_at - 1.minute)).to eq(1)
      host_that_went("offline")
      expect(exchange(run)).to eq(command: "stop", reason: "hosts_offline")
      expect(run.reload.end_figure).to eq(2)
      expect(LoadTest::RealServer.online_hosts).to eq(1)
    end
  end
end
