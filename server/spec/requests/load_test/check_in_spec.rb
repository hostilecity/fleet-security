require "rails_helper"

# The load test's check-in (FR-S.8, ADR 0039): only on the app's Unix socket, which serves nothing else.
RSpec.describe "Load test check-in", type: :request do
  let(:pair) { UNIXSocket.pair }
  let(:report) { load_test_report }

  after { pair.each(&:close) }

  def over_socket(method, path, body: nil, headers: {})
    host! "localhost"
    public_send(method, path, params: body, headers: { "CONTENT_TYPE" => "application/json" }.merge(headers), env: { "puma.socket" => pair.first, "REMOTE_ADDR" => "127.0.0.1" })
  end

  def check_in(body = report.to_json) = over_socket(:post, "/load-test/check-in", body:)

  it "keeps the last check-in, and answers what to do and how the server is set up" do
    check_in
    expect(response).to have_http_status(:ok)
    expect(response.parsed_body).to eq(
      "command" => "wait",
      "server" => { "web_processes" => 1, "web_threads" => 3, "job_processes" => 1, "job_threads" => 3, "realtime_threads" => 1, "evaluation_threads" => 2,
                    "liveness_seconds" => { "online" => 180, "stale" => 900 }, "poll_seconds" => 300, "agent_intervals" => {} }
    )
    check_in(report.merge(cores: 8).to_json)
    expect(LoadTestCheckIn.count).to eq(1)
    expect(LoadTestCheckIn.last_one).to be_answering.and have_attributes(report: include("cores" => 8))
  end

  it "tells the container of a test, and keeps no result in the last check-in" do
    allow(LoadTest::RealServer).to receive(:failing).and_return([])
    run = load_test_run
    check_in
    expect(response.parsed_body).to include("command" => "run", "run" => { "id" => run.id, "hosts" => 300, "data" => "realistic", "minutes" => 60, "arrival" => "gradual", "seed" => run.seed })
    check_in(report.merge(state: "setting_up", run: run.id, hosts_done: 0, disk_used_bytes: 0, answer_ms: 12).to_json)
    expect(run.reload.state).to eq("setting_up")
    check_in(report.merge(ended: { run: run.id, reason: "disk", at: Time.current.to_i, figure: 5 }).to_json)
    expect(run.reload).to have_attributes(state: "finished", end_reason: "disk")
    expect(LoadTestCheckIn.last_one.report.keys).not_to include("ended")
  end

  it "sends the number of web processes Puma runs" do
    expect(LoadTest::RealServer.web_processes).to eq(1) # not run by Puma here
    allow(Concurrent).to receive(:available_processor_count).and_return(4)
    { "0" => 1, "1" => 1, "5" => 5, "auto" => 4 }.each do |count, processes|
      allow(Puma).to receive(:cli_config).and_return(Puma::Configuration.new({}, {}, { "WEB_CONCURRENCY" => count }).tap(&:clamp))
      expect(LoadTest::RealServer.web_processes).to eq(processes)
    end
  end

  it "refuses what is not a check-in, and keeps nothing" do
    [ "", "{", "[]", "{}", report.except(:cores).to_json, report.merge(state: "<b>").to_json, report.merge(cores: "4").to_json,
      report.merge(disk_bytes: -1).to_json, report.merge(note: "x").to_json, report.merge(instance: "<b>").to_json, "\xff".b,
      report.merge(run: 1).to_json, report.merge(state: "running").to_json, report.merge(state: "running", run: 1).to_json, report.merge(run: 1, hosts_done: 1, disk_used_bytes: 1).to_json,
      report.merge(ended: { run: 1, reason: "<b>", at: 1 }).to_json, report.merge(ended: { run: 1, reason: "disk", at: 1 }).to_json, report.merge(ended: { run: 1, reason: "disk" }).to_json ].each do |body|
      check_in(body)
      expect(response).to have_http_status(:unprocessable_content), body.inspect
    end
    expect(LoadTestCheckIn.count).to eq(0)
  end

  it "takes the agents' figures only together, so a page never lacks one" do
    test = report.merge(state: "running", run: 1, hosts_done: 1, disk_used_bytes: 1)
    figures = { requests_due: 6.4, requests_answered: 6.4, own_limit: false, behind: false, agents_seconds: 90 }
    figures.each_key { |name| expect(LoadTest::CheckInReport.parse(test.merge(figures.except(name)).to_json)).to be_nil, name.to_s }
    %i[response_ms late_seconds].each { |name| expect(LoadTest::CheckInReport.parse(test.merge(name => 40).to_json)).to be_nil }
    [ {}, { hosts_online: 5 }, figures, figures.merge(response_ms: 40, late_seconds: 7, hosts_online: 5) ].each { |more| expect(LoadTest::CheckInReport.parse(test.merge(more).to_json)).to be_present, more.to_s }
  end

  it "takes one at a time: a second is refused at once" do
    LoadTest::CheckInsController::GATE.synchronize { check_in }
    expect(response).to have_http_status(:service_unavailable)
    expect(LoadTestCheckIn.count).to eq(0)
    check_in
    expect(response).to have_http_status(:ok)
  end

  it "is free again after an error" do
    allow(LoadTestCheckIn).to receive(:record!).and_raise(ActiveRecord::ConnectionNotEstablished)
    expect { check_in }.to raise_error(ActiveRecord::ConnectionNotEstablished)
    expect(LoadTest::CheckInsController::GATE).not_to be_locked
  end

  describe "over the socket" do
    it "serves nothing else, whatever the headers claim" do
      [ dashboard_host, agent_host ].each do |claimed|
        [ [ :get, "/up" ], [ :get, "/health" ], [ :get, "/" ], [ :get, "/sign_in" ], [ :get, "/load-test" ], [ :post, "/api/v1/heartbeat" ], [ :get, "/api/operator/v1/hosts" ],
          [ :get, "/cable" ], [ :post, "/load-test/check-in/" ], [ :post, "//load-test/check-in" ], [ :post, "/load-test/check-in.json" ] ].each do |method, path|
          over_socket(method, path, headers: { "HTTP_X_FORWARDED_HOST" => claimed, "HTTP_HOST" => claimed })
          expect([ response.status, response.body ]).to eq([ 404, "" ]), "#{method} #{path}"
        end
      end
    end

    it "takes only a POST" do
      over_socket(:get, "/load-test/check-in")
      expect(response).to have_http_status(:not_found)
    end
  end

  # AC-5.3's other side: nobody on the network can pose as the load test.
  describe "over the network" do
    it "is a 404 on every hostname, over HTTP and HTTPS, from everywhere" do
      [ dashboard_host, agent_host, "localhost", "127.0.0.1", "other.example.com" ].product([ false, true ], [ "127.0.0.1", "203.0.113.9" ]) do |name, tls, address|
        host! name
        https!(tls)
        post "/load-test/check-in", params: report.to_json, headers: { "CONTENT_TYPE" => "application/json", "X-Forwarded-Host" => "localhost" }, env: { "REMOTE_ADDR" => address }
        expect([ response.status, response.body ]).to eq([ 404, "" ])
      end
      expect(LoadTestCheckIn.count).to eq(0)
    ensure
      https!(false)
    end

    it "is no route either, however the path is written" do
      host! dashboard_host
      [ "/load-test/check-in/", "/load-test//check-in", "/load-test/check%2Din" ].each do |path|
        post path, params: report.to_json
        expect(response).to have_http_status(:not_found)
      end
      expect(LoadTestCheckIn.count).to eq(0)
    end
  end
end
