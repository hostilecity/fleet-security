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
    checked_in(state: "setting_up", hosts_done: 100, hosts_seconds: 30)
    run = load_test_run(state: "setting_up", hosts_done: 100, online_at_start: 14, created_at: 5.minutes.ago)
    get "/load-test/runs/#{run.id}"
    expect(text(".run-line")).to eq("Setting up 300 hostsRealistic dataHosts come online gradually")
    expect(text("turbo-frame")).to eq("Creating the simulated fleet 33% 100 of 300 hosts1 minute left The hour starts when this is done. Your real serverNormal Answers in 21 ms 14 of 14 hosts online"
      .sub("1 minute left", "About 1 minute left"))
    expect(page.at_css("form[action='/load-test/runs/#{run.id}/stop']").text).to eq("Stop test")
    expect(page.at_css("a[href^='/load-test/fleet']")).to be_nil
    expect(page.at_css("[data-evaluation-progress-url-value]")["data-evaluation-progress-url-value"]).to eq("/load-test/runs/#{run.id}/progress?was=setting_up")

    checked_in(state: "setting_up", hosts_done: 0, hosts_seconds: 0)
    run.update!(hosts_done: 0, minutes: 240)
    get "/load-test/runs/#{run.id}/progress?was=setting_up"
    expect(text("turbo-frame")).to include("Making the first hosts The 4 hours start when this is done.")
    expect(page.at_css("nav")).to be_nil
    # Only as fast as these hosts were made: a slow server says so.
    { [ 290, 87 ] => "Less than a minute", [ 100, 117 ] => "About 4 minutes" }.each do |(hosts, seconds), left|
      checked_in(state: "setting_up", hosts_done: hosts, hosts_seconds: seconds)
      run.update!(hosts_done: hosts)
      get "/load-test/runs/#{run.id}/progress?was=setting_up"
      expect(text("turbo-frame")).to include("#{hosts} of 300 hosts#{left} left")
    end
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
    run = load_test_run(state: "running", hosts_done: 300, running_at: Time.utc(2027, 1, 1, 14, 5), online_due_at: Time.utc(2027, 1, 1, 14, 7))
    travel_to(Time.utc(2027, 1, 1, 14, 14)) do
      LoadTestCheckIn.update_all(received_at: Time.current)
      get "/load-test/runs/#{run.id}"
      sign_in_operator if response.redirect?
      get "/load-test/runs/#{run.id}"
      expect(text(".run-line")).to eq("Running 300 hostsRealistic dataHosts come online gradually Started 9 minutes agoStops at 15:05 UTC")
      expect(text("turbo-frame")).to start_with("0 hosts onlineThe server is not keeping up. Asked for300of 300 hosts Requests answered Not measured yet Response time Not measured yet").and include("Normal Answers in 21 ms")
      expect(page.at_css(".actions a").then { |link| [ link.text, link["href"] ] }).to eq([ "Open the simulated fleet", "/load-test/fleet" ])
    end
  end

  RSpec::Matchers.define_negated_matcher :not_include, :include

  it "shows how the server copes, over the last minute" do
    checked_in(disk_free_bytes: 63.gigabytes)
    run = load_test_run(state: "running", hosts_done: 300, disk_used_bytes: 0.6.gigabytes.to_i, running_at: 4.minutes.ago)
    all = { hosts_online: 300, online_due_at: 2.minutes.ago, all_online_at: 5.minutes.ago, measured_since: 5.minutes.ago, measured_at: Time.current, lowest_online: 300, requests_due: 6.1, requests_answered: 6.1, response_ms: 1045 }
    coming = { all_online_at: nil, measured_since: nil, measured_at: nil, lowest_online: nil }
    behind = "The server is not keeping up."
    {
      all => [ "All 300 hosts are online", "The server is keeping up. Its limit is higher.", "6.1 a second", "all that are due" ],
      all.merge(all_online_at: 3.minutes.ago, measured_since: 3.minutes.ago) => [ "All 300 hosts are online", "The server is keeping up." ],
      all.merge(all_online_at: 59.seconds.ago, measured_since: 59.seconds.ago) => [ "All 300 hosts are online", "Still measuring." ],
      all.merge(requests_due: 9.0, requests_answered: 8.0, fell_behind: true) => [ "All 300 hosts are online", behind, "8 a second", "of 9 that are due" ],
      all.merge(hosts_online: 299, lowest_online: 299) => [ "299 hosts online", behind ],
      all.merge(hosts_online: 1, **coming) => [ "1 host online", behind ],
      all.merge(own_limit: true) => [ "All 300 hosts are online", LoadTestsHelper::OWN_LIMIT ],
      all.merge(own_limit: true, fell_behind: true) => [ "All 300 hosts are online", behind ],
      all.merge(hosts_online: 120, **coming, online_due_at: 1.minute.from_now) => [ "120 hosts online", "They are coming online." ]
    }.each do |measured, (headline, detail, answered, share)|
      run.update!(fell_behind: false, own_limit: false, **measured)
      get "/load-test/runs/#{run.id}/progress?was=running"
      expect([ text(".answer .big"), text(".answer .detail") ]).to eq([ headline, detail ])
      expect(page.css(".figure").map { |figure| figure.text.squish }).to include("Requests answered #{answered}#{share}", "Response time 1,045 ms95% are faster", "Disk used614 MB63 GB free") if answered
    end
    expect(page.at_css("[data-evaluation-progress-seconds-value]")["data-evaluation-progress-seconds-value"]).to eq("2")
    run.update!(requests_answered: 0.0, response_ms: nil)
    get "/load-test/runs/#{run.id}/progress?was=running"
    expect(page.css(".figure").map { |figure| figure.text.squish }).to include("Requests answered 0 a secondof 6.1 that are due", "Response time Not measured yet")
  end

  it "shows only that the hosts are there when they stay offline" do
    checked_in
    run = load_test_run(state: "running", hosts_done: 300, running_at: 10.minutes.ago, online_due_at: 8.minutes.ago, arrival: "offline")
    get "/load-test/runs/#{run.id}"
    expect(text(".run-line")).to include("Hosts stay offline")
    expect(text("turbo-frame")).to eq("300 simulated hostsThey stay offline. Your real serverNormal Answers in 21 ms")
    expect(page.at_css(".actions a")["href"]).to eq("/load-test/fleet")
  end

  it "shows how long the server took when all hosts came at once" do
    checked_in
    run = load_test_run(state: "running", hosts_done: 300, running_at: 3.minutes.ago, online_due_at: 1.minute.ago, arrival: "together", hosts_online: 300, all_online_at: 2.minutes.ago, lowest_online: 300)
    { nil => [ "The server has not caught up yet.", "Time to catch up Not yet" ],
      1 => [ "Still measuring.", "Time to catch up1 seconduntil every request was in time" ], 119 => [ "Still measuring.", "Time to catch up119 seconds" ],
      120 => [ "Still measuring.", "Time to catch up2 minutes" ], 150 => [ "Still measuring.", "Time to catch up2.5 minutes" ] }.each do |seconds, (detail, figure)|
      run.update!(caught_up_seconds: seconds)
      get "/load-test/runs/#{run.id}"
      expect(text(".run-line")).to include("Hosts come online all at once")
      expect(text(".answer .detail")).to eq(detail)
      expect(text(".figure").sub("catch up ", "catch up")).to start_with(figure.sub("catch up ", "catch up"))
    end
  end

  it "says that the test's own limit held it up when only the agents were late" do
    checked_in
    run = load_test_run(state: "running", hosts_done: 300, running_at: 10.minutes.ago, online_due_at: 8.minutes.ago, arrival: "together", hosts_online: 300, all_online_at: 9.minutes.ago, lowest_online: 300, own_limit: true)
    { false => LoadTestsHelper::OWN_LIMIT, true => "The server has not caught up yet." }.each do |behind, detail|
      run.update!(fell_behind: behind)
      get "/load-test/runs/#{run.id}"
      expect(text(".answer .detail")).to eq(detail)
    end
    run.update!(state: "finished", end_reason: "time", ended_at: Time.current, fell_behind: false)
    get "/load-test/runs/#{run.id}"
    expect(text(".answer")).to start_with("Limit not found#{LoadTestsHelper::OWN_LIMIT}")
    expect(text(".facts")).to match(/Time to catch upNot known (?!:)/)
    run.update!(online_due_at: run.ended_at)
    get "/load-test/runs/#{run.id}"
    expect(text(".facts")).to include("Time to catch upNot known: the test ended too early")
  end

  it "stops on request, once, and says so until the container has started afresh" do
    checked_in
    run = load_test_run(state: "running", running_at: Time.current)
    post "/load-test/runs/#{run.id}/stop"
    expect(response).to redirect_to("/load-test/runs/#{run.id}")
    expect(run.reload).to have_attributes(state: "stopping", end_reason: "operator", stopped_by: operator)
    follow_redirect!
    expect(text(".run-line")).to eq("Stopping 300 hostsRealistic dataHosts come online gradually")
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

  it "says what is busy while the server is not keeping up, if that was seen" do
    checked_in
    run = load_test_run(state: "running", hosts_done: 300, running_at: 5.minutes.ago, online_due_at: 3.minutes.ago, hosts_online: 200, highest_online: 210, fell_behind: true, sizing: { web_processes: 1 })
    { nil => "The server is not keeping up.", "web" => "The server is not keeping up. Its web process was busy all the time." }.each do |gave_out, detail|
      run.update!(gave_out:)
      get "/load-test/runs/#{run.id}"
      expect(text(".answer .detail")).to eq(detail)
    end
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
                         "Lasted9 minutes DataRealistic Hosts come onlineGradually Disk used1.6 GB, now free Started by#{load_test_operator.display_name}")
      get "/load-test/runs/#{finished('time', disk_used_bytes: nil).id}"
      expect(text).to include("EndedTime limit").and not_include("Disk used")
      expect(page.at_css("[role=alert]")).to be_nil
    end

    it "says what was measured, and no limit that was not seen" do
      removed = " The simulated fleet has been removed."
      all = { hosts_online: 300, online_due_at: Time.utc(2027, 1, 1, 10, 43), all_online_at: Time.utc(2027, 1, 1, 10, 42), measured_since: Time.utc(2027, 1, 1, 10, 42), measured_at: Time.utc(2027, 1, 1, 10, 48, 58), lowest_online: 300, requests_due: 6.0, requests_answered: 6.0, response_ms: 45 }
      {
        all => [ "All 300 hosts stayed online", "Its limit is higher.", "300 (all)" ],
        all.merge(data: "light") => [ "All 300 hosts stayed online, with light data", "Its limit is higher.", "300 (all)" ],
        all.merge(lowest_online: 287) => [ "This server did not keep up with 300 hosts", "At the least, 287 were online.", "Fewer than 300" ],
        all.merge(fell_behind: true) => [ "This server did not keep up with 300 hosts", "They stayed online, but not every request was answered in time.", "Fewer than 300" ],
        all.merge(own_limit: true) => [ "Limit not found", LoadTestsHelper::OWN_LIMIT, "Not found" ],
        all.merge(own_limit: true, fell_behind: true) => [ "This server did not keep up with 300 hosts", "They stayed online, but not every request was answered in time.", "Fewer than 300" ],
        all.merge(measured_since: Time.utc(2027, 1, 1, 10, 45)) => [ "Limit not found", "The test ended before it had measured for 4 minutes with every host online.", "Not found" ],
        all.merge(measured_since: nil, measured_at: nil) => [ "Limit not found", "The test ended before it had measured for 4 minutes with every host online.", "Not found" ],
        all.merge(hosts_online: 250, all_online_at: nil, measured_since: nil, measured_at: nil, lowest_online: nil, fell_behind: true) =>
          [ "This server did not keep up with 300 hosts", "At the most, 250 were online.", "Fewer than 300" ],
        all.merge(hosts_online: 250, all_online_at: nil, measured_since: nil, measured_at: nil, lowest_online: nil) =>
          [ "This server did not keep up with 300 hosts", "At the most, 250 were online.", "Fewer than 300" ],
        all.merge(hosts_online: 200, highest_online: 250, all_online_at: nil, measured_since: nil, measured_at: nil, lowest_online: nil, fell_behind: true, gave_out: "web", sizing: { web_processes: 1 }) =>
          [ "This server did not keep up with 300 hosts", "At the most, 250 were online, and 200 at the end. Its web process was busy all the time.", "Fewer than 300" ],
        all.merge(hosts_online: 200, highest_online: 300, lowest_online: 200, fell_behind: true, gave_out: "web", sizing: { web_processes: 4 }) =>
          [ "This server did not keep up with 300 hosts", "At the most, 300 were online, and 200 at the end. Its 4 web processes were busy all the time.", "Fewer than 300" ],
        all.merge(fell_behind: true, gave_out: "cores") =>
          [ "This server did not keep up with 300 hosts", "They stayed online, but not every request was answered in time. All processor cores that a test may use were busy.", "Fewer than 300" ],
        all.merge(hosts_online: 120, online_due_at: Time.utc(2027, 1, 1, 10, 50), all_online_at: nil, lowest_online: nil) => [ "Limit not found", "The test ended before every host was online. 120 hosts were online.", "Not found" ],
        all.merge(hosts_online: 1, online_due_at: Time.utc(2027, 1, 1, 10, 50), all_online_at: nil, lowest_online: nil) => [ "Limit not found", "The test ended before every host was online. 1 host was online.", "Not found" ]
      }.each do |measured, (headline, detail, kept)|
        run = finished("operator", stopped_by: operator, **measured)
        get "/load-test/runs/#{run.id}"
        expect([ text(".answer .big"), text(".answer .detail") ]).to eq([ headline, detail + removed ])
        expect(text(".facts")).to include("Requests answered6 a second Response time95% within 45 ms")
        checked_in
        get "/load-test"
        expect(text("table.past tbody tr:first-child td[data-label='Kept online']")).to eq(kept)
      end
    end

    it "says no limit when it did not end as asked, whatever was measured until then" do
      all = { hosts_online: 300, all_online_at: Time.utc(2027, 1, 1, 10, 42), measured_since: Time.utc(2027, 1, 1, 10, 42), measured_at: Time.utc(2027, 1, 1, 10, 48, 58), lowest_online: 300 }
      %w[slow process interrupted deploy].product([ all, all.merge(fell_behind: true), all.merge(own_limit: true) ]).each do |reason, measured|
        get "/load-test/runs/#{finished(reason, **measured).id}"
        expect([ text(".answer .big"), text(".answer .detail") ]).to eq([ "Limit not found", "300 hosts were online when it stopped. The simulated fleet has been removed." ])
        checked_in
        get "/load-test"
        expect(text("table.past tbody tr:first-child td[data-label='Kept online']")).to eq("Not found")
      end
    end

    it "says how long the server took when all hosts came at once" do
      common = { arrival: "together", hosts_online: 300, all_online_at: Time.utc(2027, 1, 1, 10, 42), online_due_at: Time.utc(2027, 1, 1, 10, 43), lowest_online: 300, measured_since: Time.utc(2027, 1, 1, 10, 43), measured_at: Time.utc(2027, 1, 1, 10, 48, 58) }
      {
        { caught_up_seconds: 48 } => [ "All 300 hosts stayed online", "Its limit is higher.", "48 seconds", "300 (all)" ],
        {} => [ "This server did not keep up with 300 hosts", "They stayed online, but not every request was answered in time.", "Not before the test ended", "Fewer than 300" ]
      }.each do |caught_up, (headline, detail, time, kept)|
        get "/load-test/runs/#{finished('time', **common, **caught_up).id}"
        expect([ text(".answer .big"), text(".answer .detail") ]).to eq([ headline, "#{detail} The simulated fleet has been removed." ])
        expect(text(".facts")).to include("Hosts come onlineAll at once", "Time to catch up#{time}")
        checked_in
        get "/load-test"
        expect(text("table.past tbody tr:first-child td[data-label='Kept online']")).to eq(kept)
      end
    end

    it "says nothing of the server when the hosts stayed offline" do
      run = finished("time", arrival: "offline")
      get "/load-test/runs/#{run.id}"
      expect([ text(".answer .big"), text(".answer .detail") ]).to eq([ "300 of 300 hosts made", "The simulated fleet has been removed." ])
      expect(text(".facts")).to include("Hosts come onlineStay offline")
      expect(text).not_to match(/limit is|not found|keep up/i)
      checked_in
      get "/load-test"
      expect(text("table.past tbody tr:first-child td[data-label='Kept online']")).to eq("Stayed offline")
    end

    it "says how many requests were due when not all were answered" do
      run = finished("operator", stopped_by: operator, hosts_online: 300, requests_due: 6.4, requests_answered: 0.0)
      get "/load-test/runs/#{run.id}"
      expect(text(".facts")).to include("Requests answered0 a second of 6.4 that were due Data")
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
        [ "setup_stuck", 10 ] => "Stopped automatically: the set-up got stuck. It got no further for 10 minutes.",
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
