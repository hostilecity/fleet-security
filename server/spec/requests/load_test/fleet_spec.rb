require "rails_helper"

# The simulated fleet on the real server (FR-S.8, docs/backlog/specs/lt-sim-dash.md): what it passes on, what it shows instead,
# and under which headers. The copy's own side is in spec/lib/load_test/read_only_spec.rb.
RSpec.describe "Simulated fleet", type: :request do
  let(:shown) { LoadTest::SimulatedPage::Answer.new(status: 200, content: "<h1>Risk</h1><p>simulated</p>".html_safe, heading: "Risk <b>") }
  let(:headers) { { "Accept" => "text/html", "User-Agent" => "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36" } }

  before do
    host! dashboard_host
    https!
    load_testing_on
    allow(LoadTest::SimulatedPage).to receive(:get).and_return(shown)
  end

  def running = load_test_run(state: "running", running_at: Time.current)
  def heading = page.at_css("h1").text

  it "asks for a sign-in first, and then goes on to the page" do
    running
    get "/load-test/fleet/risk"
    expect(response).to redirect_to("/sign_in")
    expect(session[:return_to]).to eq("/load-test/fleet/risk")
    expect(LoadTest::SimulatedPage).not_to have_received(:get)
  end

  describe "signed in" do
    before { sign_in_operator }

    it "passes on the path, two headers and nothing else, and writes the page and its headers itself" do
      running
      get("/load-test/fleet/hosts/1?q=a%2Fb", headers: headers.merge("Referer" => "https://#{dashboard_host}/hosts", "Authorization" => "none"))
      expect(LoadTest::SimulatedPage).to have_received(:get).once.with("/load-test/fleet/hosts/1?q=a%2Fb", host: dashboard_host, headers:)
      expect([ response.status, response.media_type, page.at_css("main").inner_html, page.title ]).to eq([ 200, "text/html", "<h1>Risk</h1>\n<p>simulated</p>\n", "Risk <b> · Simulated fleet" ])
      expect(page.at_css(".sim-banner").text.squish).to eq("Simulated fleet. None of these hosts are real, and nothing here can be changed.Back to the load test")
      expect(page.at_css(".sim-banner a")["href"]).to eq("/load-test")
      expect(page.css("script").map { |script| script["src"] }).to match([ %r{\A/assets/load_test_refresh-\h{8}\.js\z} ])
      expect(response.headers).to include("x-content-type-options" => "nosniff", "x-frame-options" => "DENY", "cache-control" => "no-store", "x-dns-prefetch-control" => "off")
      site = "https://#{dashboard_host}"
      expect(response.headers["content-security-policy"]).to match(
        %r{\Adefault-src\ 'none';\ script-src\ #{site}/assets/load_test_refresh-\h{8}\.js;\ style-src\ #{site}/assets/;\ font-src\ #{site}/assets/;\ img-src\ #{site}/favicon\.ico\ data:;
           \ connect-src\ #{site}/load-test/fleet\ #{site}/load-test/fleet/;\ form-action\ #{site}/load-test/fleet\ #{site}/load-test/fleet/;\ frame-src\ 'none';\ child-src\ 'none';\ object-src\ 'none';\ base-uri\ 'none';\ frame-ancestors\ 'none'\z}x
      )
    end

    it "has the menu of the simulated fleet, and marks where the page is" do
      running
      root = "/load-test/fleet"
      get "#{root}/hosts/1/packages?q=1"
      expect(page.css("header nav a").to_h { |link| [ link.text, link["href"] ] }).to eq(
        "Overview" => "#{root}/", "Hosts" => "#{root}/hosts", "Findings" => "#{root}/risk", "CVEs" => "#{root}/cves", "Decisions" => "#{root}/risk/decisions", "Results" => "#{root}/compliance", "Rules" => "#{root}/rules", "Tasks" => "#{root}/tasks",
        "Agents" => "#{root}/agents", "Data sources" => "#{root}/data-sources", "Audit log" => "#{root}/audit"
      )
      real = NavigationHelper::NAVIGATION.flat_map(&:entries).map(&:label)
      expect(page.css("header nav a").map(&:text)).to eq(real - [ "Exceptions", "Alerts", "Load test", "Settings" ]) # the real menu's words and order
      { root => "Overview", "#{root}/hosts/1" => "Hosts", "#{root}/risk" => "Findings", "#{root}/risk/decisions" => "Decisions", "#{root}/data-sources/imports/1" => "Data sources", "#{root}/x" => nil }.each do |path, entry|
        get path
        expect(page.at_css("[aria-current]")&.text).to eq(entry), path
      end
    end

    # The copy says only the status. Its own page would be the real dashboard's, and speak of a real host.
    it "says in its own words, in the simulated fleet's frame, that there is no page" do
      running
      { 403 => [ "Not available in the simulated fleet", "This page only changes things. Go to the simulated fleet" ], 404 => [ "There is no such page in the simulated fleet", "Go to the simulated fleet" ],
        406 => [ "There is no such page in the simulated fleet", "Go to the simulated fleet" ],
        **[ 500, 502 ].index_with([ "The simulated fleet could not show this page", "This says nothing about your real server. Go to the simulated fleet" ]) }.each do |status, (title, words)|
        allow(LoadTest::SimulatedPage).to receive(:get).and_return(LoadTest::SimulatedPage::Answer.new(status:))
        get "/load-test/fleet/hosts/999"
        expect([ response.status, heading, page.at_css("main p").text, page.at_css("script") ]).to eq([ status, title, words, nil ])
        expect(page.css("a").map { |link| link["href"] }.grep_v(%r{\A/load-test/fleet/})).to eq([ "#main", "/load-test" ])
        expect(page.at_css(".sim-banner")).to be_present
      end
    end

    it "follows a redirect of the copy" do
      running
      allow(LoadTest::SimulatedPage).to receive(:get).and_return(LoadTest::SimulatedPage::Answer.new(status: 302, redirect: "/load-test/fleet/risk"))
      get "/load-test/fleet/x"
      expect(response).to redirect_to("/load-test/fleet/risk")
    end

    it "says that it is busy when there is no page" do
      running
      allow(LoadTest::SimulatedPage).to receive(:get).and_return(nil)
      get "/load-test/fleet"
      expect([ response.status, heading, page.at_css("[data-refresh]")["data-refresh"], page.at_css("[data-refresh]").text ]).to eq([ 503, "The simulated fleet is busy", "waiting", "Refreshes every 10 seconds" ])
      expect(page.at_css("main p").text).to eq("It has all the work it can take. This page tries again by itself.")
      expect(page.css("script").map { |script| script["src"] }).to match([ %r{\A/assets/load_test_refresh-\h{8}\.js\z} ])
      expect(response.headers["content-security-policy"]).to start_with("default-src 'none'; script-src https://#{dashboard_host}#{page.at_css('script')['src']};")
    end

    it "says that the test has ended, and leads to its result" do
      load_test_run(state: "finished", end_reason: "time", ended_at: Time.current)
      last = load_test_run(state: "finished", end_reason: "time", ended_at: Time.current)
      get "/load-test/fleet/hosts/1"
      expect([ response.status, heading, page.at_css("main p").text ]).to eq([ 410, "This load test has ended", "The simulated fleet has been removed. See the result" ])
      expect(page.at_css("main a")["href"]).to eq("/load-test/runs/#{last.id}")
      expect([ page.at_css("script"), page.at_css("[data-refresh]") ]).to eq([ nil, nil ])
      expect(LoadTest::SimulatedPage).not_to have_received(:get)
    end

    it "leads to the Load test tab when no test runs, or load testing is off" do
      get "/load-test/fleet"
      expect(response).to redirect_to("/load-test")
      run = running
      %w[requested setting_up stopping].each do |state|
        run.update!(state:, **(state == "stopping" ? { end_reason: "operator", ended_at: Time.current } : {}))
        get "/load-test/fleet"
        expect(response).to redirect_to("/load-test")
      end
      run.update!(state: "running", end_reason: nil, ended_at: nil)
      allow(Rails.configuration.x.load_test).to receive(:on).and_return(false)
      get "/load-test/fleet"
      expect(response).to redirect_to("/load-test")
      expect(LoadTest::SimulatedPage).not_to have_received(:get)
    end

    it "refuses a way out of the simulated fleet, and everything but a GET" do
      running
      %w[/load-test/fleet/../settings /load-test/fleet/%2e%2e/settings /load-test/fleet/..%2Fsettings].each do |path|
        get path
        expect(response).to have_http_status(:not_found), path
      end
      %i[post put patch delete].each do |method|
        public_send(method, "/load-test/fleet/hosts")
        expect(response).to have_http_status(:not_found)
      end
      expect(LoadTest::SimulatedPage).not_to have_received(:get)
    end

    it "is not on the agents' hostname" do
      running
      host! agent_host
      get "/load-test/fleet"
      expect([ response.status, response.body ]).to eq([ 404, "" ])
    end

    it "counts a page as the operator's activity, and its refreshes not" do
      running
      session = OperatorSession.sole
      { {} => true, { "X-Load-Test-Refresh" => "1" } => false }.each do |extra, counts|
        session.update_column(:last_seen_at, 10.minutes.ago)
        get("/load-test/fleet", headers: extra)
        expect(session.reload.last_seen_at > 5.minutes.ago).to be(counts)
      end
    end

    it "tells an open page that the session has ended, and changes nothing else" do
      running
      get "/load-test/fleet"
      OperatorSession.sole.update_column(:last_seen_at, 3.hours.ago)
      get "/load-test/fleet", headers: { "X-Load-Test-Refresh" => "1" }
      expect([ response.status, response.body, session[:return_to] ]).to eq([ 401, "", nil ])
      expect(LoadTest::SimulatedPage).to have_received(:get).once
      get "/load-test/fleet/risk"
      expect(response).to redirect_to("/sign_in")
    end
  end
end
