require "rails_helper"

# A load test's own page (FR-S.8, mockups docs/mockups/load-test).
RSpec.describe "Load test page", type: :request do
  before do
    host! dashboard_host
    load_testing_on
    allow(LoadTest::RealServer).to receive(:failing).and_return([])
    sign_in_operator
  end

  let(:operator) { Operator.find_by!(email: "operator@example.com") }

  def page = Nokogiri::HTML(response.body)
  def text(css = "main") = page.at_css(css).text.squish
  def checked_in(**report) = LoadTestCheckIn.record!(load_test_report(**{ answer_ms: 21 }.merge(report)))

  it "shows the set-up, the real server and Stop, and refreshes its figures only" do
    checked_in
    run = load_test_run(state: "setting_up", hosts_done: 100, online_at_start: 14, created_at: 30.seconds.ago)
    get "/load-test/runs/#{run.id}"
    expect(text(".run-line")).to eq("Setting up 300 hostsRealistic data")
    expect(text("turbo-frame")).to eq("Creating the simulated fleet 33% 100 of 300 hosts1 minute left The hour starts when this is done. Your real serverNormal Answers in 21 ms 14 of 14 hosts online"
      .sub("1 minute left", "About 1 minute left"))
    expect(page.at_css("form[action='/load-test/runs/#{run.id}/stop']").text).to eq("Stop test")
    expect(page.at_css("a[href^='/load-test/fleet']")).to be_nil
    expect(page.at_css("[data-evaluation-progress-url-value]")["data-evaluation-progress-url-value"]).to eq("/load-test/runs/#{run.id}/progress?was=setting_up")

    run.update!(hosts_done: 0, minutes: 240)
    get "/load-test/runs/#{run.id}/progress?was=setting_up"
    expect(text("turbo-frame")).to include("Making the first hosts The 4 hours start when this is done.")
    expect(page.at_css("nav")).to be_nil
    run.update!(hosts_done: 290)
    get "/load-test/runs/#{run.id}/progress?was=setting_up"
    expect(text("turbo-frame")).to include("290 of 300 hostsLess than a minute left")
  end

  it "says so when the real server is slow, or was not well before the test" do
    run = load_test_run(state: "running", running_at: Time.current)
    { 500 => "Normal", 501 => "Slow" }.each do |milliseconds, words|
      checked_in(answer_ms: milliseconds)
      get "/load-test/runs/#{run.id}/progress?was=running"
      expect(text(".real .lamp")).to eq(words)
    end
    allow(LoadTest::RealServer).to receive(:failing).and_return([ "jobs" ])
    get "/load-test/runs/#{run.id}/progress?was=running"
    expect(text(".real .lamp")).to eq("Needs attention")
  end

  it "does not count its refreshes as the operator's activity" do
    checked_in
    run = load_test_run(state: "running", running_at: Time.current)
    expect_any_instance_of(OperatorSession).not_to receive(:record_activity!)
    get "/load-test/runs/#{run.id}/progress?was=running"
  end

  it "loads the whole page once when the state has changed" do
    checked_in
    run = load_test_run(state: "running", running_at: Time.current)
    get "/load-test/runs/#{run.id}/progress?was=setting_up"
    expect(page.at_css("[data-controller='refresh-after']")["data-refresh-after-seconds-value"]).to eq("0")
    expect(page.at_css("[data-controller='evaluation-progress']")).to be_nil
  end

  it "shows a running test, and when it stops by itself" do
    checked_in
    run = load_test_run(state: "running", hosts_done: 300, running_at: Time.utc(2027, 1, 1, 14, 5))
    travel_to(Time.utc(2027, 1, 1, 14, 14)) do
      LoadTestCheckIn.update_all(received_at: Time.current)
      get "/load-test/runs/#{run.id}"
      sign_in_operator if response.redirect?
      get "/load-test/runs/#{run.id}"
      expect(text(".run-line")).to eq("Running 300 hostsRealistic data Started 9 minutes agoStops at 15:05 UTC")
      expect(text("turbo-frame")).to start_with("300 simulated hostsThey are all offline: this version does not bring them online yet.").and include("Normal Answers in 21 ms").and not_include("hosts online")
      expect(page.at_css(".actions a").then { |link| [ link.text, link["href"] ] }).to eq([ "Open the simulated fleet", "/load-test/fleet" ])
    end
  end

  RSpec::Matchers.define_negated_matcher :not_include, :include

  it "stops on request, once, and says so until the container has started afresh" do
    checked_in
    run = load_test_run(state: "running", running_at: Time.current)
    post "/load-test/runs/#{run.id}/stop"
    expect(response).to redirect_to("/load-test/runs/#{run.id}")
    expect(run.reload).to have_attributes(state: "stopping", end_reason: "operator", stopped_by: operator)
    follow_redirect!
    expect(text(".run-line")).to eq("Stopping 300 hostsRealistic data")
    expect(text("turbo-frame")).to eq("Removing the simulated fleet WorkingThis takes a few seconds.")
    expect(page.at_css("form[action$='/stop']")).to be_nil
    post "/load-test/runs/#{run.id}/stop"
    expect(AuditEntry.where(action: "load_test.stopped").count).to eq(1)
  end

  it "keeps the reason of an automatic stop that came at the same moment, with one audit entry" do
    checked_in
    run = load_test_run(state: "running", running_at: Time.current)
    allow_any_instance_of(LoadTestRun).to receive(:with_lock).and_wrap_original do |lock, &block|
      LoadTestRun.find(run.id).stop!("slow") # between reading the run and locking it
      lock.call(&block)
    end
    post "/load-test/runs/#{run.id}/stop"
    expect(run.reload).to have_attributes(end_reason: "slow", stopped_by: nil)
    expect(AuditEntry.where(action: "load_test.stopped").count).to eq(1)
  end

  it "does not say that it is removed while something is left" do
    checked_in(state: "leftover", left_bytes: 1.gigabyte)
    run = load_test_run(state: "stopping", end_reason: "disk", ended_at: Time.current)
    get "/load-test/runs/#{run.id}"
    expect(text("turbo-frame")).to start_with("The last test is not fully removed yet. 1 GB is left.")
    expect(text).not_to include("has been removed")
  end

  it "says when the container no longer answers" do
    run = load_test_run(state: "running", running_at: Time.current)
    get "/load-test/runs/#{run.id}"
    expect(text("turbo-frame")).to start_with("Load testing is not answering. It has not been heard from yet.")
  end

  describe "once it is over" do
    def finished(reason, **attributes)
      load_test_run(state: "finished", end_reason: reason, hosts_done: 300, disk_used_bytes: 1.6.gigabytes.to_i, created_at: Time.utc(2027, 1, 1, 10, 40), ended_at: Time.utc(2027, 1, 1, 10, 49), **attributes)
    end

    it "sums up one that ended as asked" do
      run = finished("operator", stopped_by: operator)
      get "/load-test/runs/#{run.id}"
      expect(text).to end_with("Load test of 300 hosts2027-01-01 10:40 UTC New test 300 of 300 hosts madeThe simulated fleet has been removed. EndedStopped by #{operator.display_name} " \
                         "Lasted9 minutes DataRealistic Disk used1.6 GB, now free Started by#{load_test_operator.display_name}")
      get "/load-test/runs/#{finished('time', disk_used_bytes: nil).id}"
      expect(text).to include("EndedTime limit").and not_include("Disk used")
      expect(page.at_css("[role=alert]")).to be_nil
    end

    it "says why it stopped by itself, with the time and the figure" do
      {
        "slow" => "Stopped automatically: your real server was slowing down. At 10:49 UTC it took more than a second to answer, three times in a row.",
        "unanswered" => "Stopped automatically: your real server stopped answering. It did not answer for 30 seconds, until 10:49 UTC.",
        "jobs" => "Stopped automatically: your real server needs attention. Its background jobs stopped running at 10:49 UTC.",
        "database" => "Stopped automatically: your real server needs attention. Its database had a problem at 10:49 UTC.",
        "live_updates" => "Stopped automatically: your real server needs attention. Its live updates stopped at 10:49 UTC.",
        [ "hosts_offline", 3 ] => "Stopped automatically: real hosts went offline. 3 of your 14 hosts were no longer online at 10:49 UTC.",
        [ "disk", 9.8.gigabytes.to_i ] => "Stopped automatically: the disk was filling up. Only 9.8 GB was free at 10:49 UTC.",
        [ "memory", 480.megabytes ] => "Stopped automatically: the server was running out of memory. Only 480 MB was free at 10:49 UTC.",
        "process" => "Stopped automatically: the simulated server failed. It stopped by itself at 10:49 UTC. This says nothing about your real server.",
        "disk_slow" => "Stopped automatically: the disk was too slow. It did not answer for 5 seconds at 10:49 UTC.",
        [ "disk_used", 2.4.gigabytes.to_i ] => "Stopped automatically: the test used too much disk. It used 2.4 GB and should have needed 1.59 GB.",
        [ "setup_time", 10 ] => "Stopped automatically: the set-up took too long. It was not done after 10 minutes.",
        "interrupted" => "Interrupted. The server or the test restarted at 10:49 UTC.",
        "deploy" => "Ended by a deploy. A new version was deployed at 10:49 UTC."
      }.each do |(reason, figure), notice|
        run = finished(reason, end_figure: figure, online_at_start: 14)
        get "/load-test/runs/#{run.id}"
        expect(text(".notice.error[role=alert]").gsub(/\.(?=[A-Z]|\d of)/, ". ")).to eq(notice)
      end
      covered = LoadTestsHelper::STOPS.keys + LoadTestsHelper::ENDS.keys + [ "operator" ]
      expect(covered).to match_array(LoadTest::CheckInReport::REASONS + LoadTest::RealServer::CHECKS.keys + %w[operator hosts_offline deploy])
    end
  end

  it "shows its start and stop in the audit log" do
    checked_in
    post "/load-test", params: { hosts: "300", data: "light", minutes: "60" }
    post "/load-test/runs/#{LoadTestRun.sole.id}/stop"
    get "/audit"
    expect(text).to include("Load test started").and include("Load test stopped").and include("Simulated hosts")
  end

  it "is a 404 for a test there never was" do
    get "/load-test/runs/999999"
    expect(response).to have_http_status(:not_found)
  end
end
