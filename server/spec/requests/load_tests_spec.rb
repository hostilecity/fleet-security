require "rails_helper"

# The Load test tab (FR-S.8, mockups docs/mockups/load-test).
RSpec.describe "Load test tab", type: :request do
  before { host! dashboard_host }

  def checked_in(at: Time.current, **report)
    LoadTestCheckIn.record!(load_test_report(**report))
    LoadTestCheckIn.update_all(received_at: at)
  end

  def page = Nokogiri::HTML(response.body)
  def text = page.at_css("main").text.squish

  it "needs a signed-in operator" do
    get "/load-test"
    expect(response).to redirect_to("/sign_in")
    post "/load-test"
    expect(response).to redirect_to("/sign_in")
    expect(LoadTestRun.count).to eq(0)
  end

  it "is off unless the deploy turned it on" do
    expect(Rails.configuration.x.load_test.on).to be(false)
  end

  context "when signed in" do
    before { sign_in_operator }

    it "says that load testing is turned off, and how to turn it on, and starts nothing" do
      checked_in # left from when it was on
      get "/load-test"
      expect(text).to end_with("Load testing is turned off Turn it onIn GitHub, set the variable FLEET_LOAD_TEST to true.DeployRun the Deploy workflow.")
      post "/load-test", params: { hosts: 300, data: "light", minutes: 60 }
      expect(LoadTestRun.count).to eq(0)
    end

    it "follows Agents in the menu, marked on its own page" do
      get "/load-test"
      links = page.css("nav[aria-label=Main] a")
      expect(links.map(&:text).each_cons(2)).to include([ "Agents", "Load test" ])
      expect(links.select { |link| link["aria-current"] }.map(&:text)).to eq([ "Load test" ])
    end

    describe "turned on" do
      before { load_testing_on }

      it "offers 300 realistic hosts for an hour, sizes up to 1,000, and says what the test needs" do
        checked_in
        get "/load-test"
        expect(page.css("fieldset label").map { |label| label.text.squish }).to eq([ "300", "1,000", "Other", "Realistic", "Light", "1 hour", "4 hours" ])
        expect(page.css("input[checked]").map { |input| input["value"] }).to eq(%w[300 realistic 60])
        expect(page.at_css("input[type=number]").to_h).to include("min" => "1", "max" => "1000")
        expect(page.at_css(".need").text.squish).to eq("Disk 1.59 GB of 64 GB freeSet-up about 2 minutes")
        expect(page.at_css("button[type=submit].btn")["aria-disabled"]).to be_nil
        expect(text).not_to include("Previous tests")
      end

      it "works the needs out again for other settings, in their frame alone" do
        checked_in
        get "/load-test/need", params: { hosts: "other", other_hosts: "500", data: "light", minutes: "240" }
        expect(page.at_css("turbo-frame#load_test_need").text.squish).to eq("Disk 1.02 GB of 64 GB freeSet-up about 1 minute Start test")
        expect(page.at_css("nav")).to be_nil
      end

      it "starts a test and leads to its page, which the tab does too until it is over" do
        checked_in
        post "/load-test", params: { hosts: "1000", data: "light", minutes: "240" }
        run = LoadTestRun.sole
        expect(run).to have_attributes(hosts: 1_000, data: "light", minutes: 240, state: "requested", started_by: Operator.find_by!(email: "operator@example.com"))
        expect(response).to redirect_to("/load-test/runs/#{run.id}")
        get "/load-test"
        expect(response).to redirect_to("/load-test/runs/#{run.id}")
        post "/load-test", params: { hosts: "300", data: "light", minutes: "60" }
        expect(response).to redirect_to("/load-test")
        expect(LoadTestRun.count).to eq(1)
      end

      it "refuses what the disk cannot take, with what would fit" do
        checked_in(disk_free_bytes: 11.gigabytes + 100.megabytes)
        post "/load-test", params: { hosts: "300", data: "realistic", minutes: "60" }
        expect(response).to have_http_status(:unprocessable_content)
        expect(LoadTestRun.count).to eq(0)
        expect(page.at_css(".need[role=alert]").text.squish).to eq("Not enough disk. 300 hosts with realistic data need 1.59 GB. This test can use 1.1 GB. Use light data (1.01 GB) Use 50 hosts")
        expect(page.at_css("button[type=submit].btn")["aria-disabled"]).to eq("true")
        get page.css(".need a").last["href"]
        expect(page.css("input[checked]").map { |input| input["value"] }).to eq(%w[other realistic 60])
        expect(page.at_css("input[type=number]")["value"]).to eq("50")
        checked_in(disk_free_bytes: 9.gigabytes)
        get "/load-test"
        expect(page.at_css(".need").text.squish).to eq("Not enough disk. 300 hosts with realistic data need 1.59 GB. This test can use 0 Bytes.")
      end

      it "refuses what the memory cannot take, a resized server, and a number out of range" do
        checked_in(memory_free_bytes: 2.gigabytes)
        get "/load-test"
        expect(page.at_css(".need").text.squish).to eq("Not enough free memory. A test needs 3.5 GB free. This server has 2 GB free now.")
        checked_in(memory_bytes: 2.gigabytes, deploy_memory_bytes: 2.gigabytes)
        get "/load-test"
        expect(page.at_css(".need").text.squish).to eq("This server has too little memory for a test. It has 2 GB. Give it at least 6 GB, then run the Deploy workflow.")
        checked_in(cores: 8)
        get "/load-test"
        expect(page.at_css(".need").text.squish).to eq("This server's size has changed. Run the Deploy workflow, so that load testing knows its new size.")
        checked_in
        post "/load-test", params: { hosts: "other", other_hosts: "5000", data: "light", minutes: "60" }
        expect(page.at_css(".need").text.squish).to eq("Choose from 1 to 1,000 hosts.")
        post "/load-test", params: { hosts: "300", data: "none", minutes: "60" }
        expect(response).to redirect_to("/load-test")
        expect(LoadTestRun.count).to eq(0)
      end

      describe "on a small server" do
        let(:box) { page.at_css(".notice.size[role=status]")&.then { |box| [ box.at_css("strong").text, *box.css("p").map(&:text) ] } }

        def server(cores, gigabytes, web: 1, **more)
          allow(LoadTest::RealServer).to receive(:web_processes).and_return(web)
          memory = (gigabytes * 0.96).gigabytes.to_i / 1.megabyte * 1.megabyte # a server says a little less than it was given
          { cores:, deploy_cores: cores, limit_cores: cores - 0.5, memory_bytes: memory, deploy_memory_bytes: memory, limit_bytes: (memory / 2 / 1.megabyte * 1.megabyte).clamp(3.gigabytes, 8.gigabytes) }.merge(more)
        end

        def ask(hosts) = get("/load-test/need", params: { hosts: "other", other_hosts: hosts.to_s, data: "light", minutes: "60" })

        before { stub_const("LoadTest::Limits::HOSTS", 1..1_000_000) }

        it "says what is short, what it has, and about what the test needs, and still starts" do
          checked_in(**server(2, 6))
          ask(10_000)
          expect(box).to eq([ "This server is small for 10,000 active hosts.", "It has 2 CPU cores; this test needs about 4.", "It has 6 GB of memory; this test needs about 8 GB.", "You can still start. The test shows how many stay online." ])
          expect(page.at_css("button[type=submit]")["aria-disabled"]).to be_nil
          post "/load-test", params: { hosts: "other", other_hosts: "10000", data: "light", minutes: "60" }
          expect(LoadTestRun.sole).to have_attributes(hosts: 10_000, sizing: include("limit_cores" => 1.5))
        end

        it "names the settings when they use too few of the cores" do
          checked_in(**server(8, 16))
          ask(10_000)
          expect(box).to eq([ "This server is small for 10,000 active hosts.", "Its settings use about 1 CPU core for requests; this test needs about 3.", "You can still start. The test shows how many stay online." ])
        end

        it "names a limit that was set by hand" do
          checked_in(**server(8, 32, web: 8, limit_cores: 1.5, limit_bytes: 3.gigabytes))
          ask(10_000)
          expect(box).to eq([ "This server is small for 10,000 active hosts.", "Tests may use 1.5 CPU cores; this one needs about 3.", "Tests may use 3 GB of memory; this one needs about 4 GB.", "You can still start. The test shows how many stay online." ])
        end

        it "expects no single server to keep a million, and gives no core count" do
          checked_in(**server(8, 16, web: 8))
          ask(1_000_000)
          expect(box).to eq([ "No single server is expected to keep 1,000,000 hosts active.", "Perhaps 25,000 stay online on this one. That is an estimate until a test has run." ])
        end

        it "says nothing when it is large enough" do
          checked_in(**server(4, 16))
          [ 300, 1_000 ].each { |hosts| ask(hosts); expect(box).to be_nil }
        end

        it "refuses first, in the same box" do
          checked_in(**server(2, 6), memory_free_bytes: 3.gigabytes)
          ask(10_000)
          expect(page.at_css(".need[role=alert]").text.squish).to eq("Not enough free memory. A test needs 3.5 GB free. This server has 3 GB free now." \
                                                                     "It has 2 CPU cores; this test needs about 4.It has 6 GB of memory; this test needs about 8 GB.")
          expect(box).to be_nil
          expect(page.at_css("button[type=submit]")["aria-disabled"]).to eq("true")
          checked_in(**server(2, 6), disk_free_bytes: 11.gigabytes)
          ask(10_000)
          expect(page.at_css(".need[role=alert]").text.squish).to match(/\ANot enough disk\. .*It has 2 CPU cores; this test needs about 4\./)
        end
      end

      it "asks to load the page again when the container stopped answering meanwhile" do
        checked_in(at: 1.minute.ago)
        get "/load-test/need"
        expect(text_of_frame).to start_with("A test cannot start now. Load this page again.")
      end

      def text_of_frame = page.at_css("turbo-frame").text.squish

      it "is not answering when nothing was heard for 30 seconds, or ever" do
        checked_in(at: 29.seconds.ago)
        get "/load-test"
        expect(page.at_css("form.lt-form")).to be_present
        checked_in(at: 4.minutes.ago)
        get "/load-test"
        expect(text).to end_with("Load testing is not answering. It was last heard from 4 minutes ago. If it does not come back, run the Deploy workflow again.")
        LoadTestCheckIn.delete_all
        get "/load-test"
        expect(text).to end_with("Load testing is not answering. It has not been heard from yet. If it does not come back, run the Deploy workflow again.")
        expect(page.at_css("form.lt-form")).to be_nil
      end

      it "offers no test when its container has a network, or when the last test is not gone" do
        checked_in(state: "network")
        get "/load-test"
        expect(text).to end_with("Load testing has stopped itself. Its container has a network, which it must not have. Run the Deploy workflow again.")
        checked_in(state: "leftover", left_bytes: 1.5.gigabytes.to_i)
        get "/load-test"
        expect(text).to end_with("The last test is not fully removed yet. 1.5 GB is left. This is tried again every minute, and a new test can start once it is gone. Your real fleet is not affected.")
      end

      it "lists the last twenty tests, newest first" do
        checked_in
        22.times { |i| load_test_run(hosts: i + 1, state: "finished", end_reason: "time", ended_at: Time.current, created_at: (70 - i).minutes.ago) }
        load_test_run(hosts: 1_000, data: "light", state: "finished", end_reason: "slow", ended_at: Time.current, created_at: 9.minutes.ago)
        get "/load-test"
        rows = page.css("table.past tbody tr")
        expect(rows.size).to eq(20)
        expect(rows.first.css("td").drop(1).map { |cell| cell.text.squish }).to eq([ "1,000", "None", "Light", "9 minutes", "Stopped automatically: your real server was slowing down" ])
        expect(rows.last.css("td").drop(1).map { |cell| cell.text.squish }).to eq([ "4", "None", "Realistic", "about 1 hour", "Time limit" ])
      end
    end
  end
end
