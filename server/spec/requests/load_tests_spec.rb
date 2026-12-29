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

      it "offers 300 realistic hosts for an hour, sizes up to 10,000, and says what the test needs" do
        checked_in
        get "/load-test"
        expect(page.css("fieldset label").map { |label| label.text.squish }).to eq([ "300", "1,000", "5,000", "10,000", "Other", "Realistic", "Light", "Gradually", "All at once", "Stay offline", "1 hour", "4 hours" ])
        expect(page.css("input[checked]").map { |input| input["value"] }).to eq(%w[300 realistic gradual 60])
        expect(page.at_css("input[type=number]").to_h).to include("min" => "1", "max" => "10000")
        expect(page.at_css(".need").text.squish).to eq("Disk 1.59 GB of 64 GB freeSet-up about 3 minutes")
        expect(page.at_css("button[type=submit].btn")["aria-disabled"]).to be_nil
        expect(text).not_to include("Previous tests")
      end

      it "works the needs out again for other settings, in their frame alone" do
        checked_in
        get "/load-test/need", params: { hosts: "other", other_hosts: "500", data: "light", minutes: "240" }
        expect(page.at_css("turbo-frame#load_test_need").text.squish).to eq("Disk 1.02 GB of 64 GB freeSet-up about 2 minutes Start test")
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

      it "starts one whose hosts stay offline" do
        checked_in(memory_free_bytes: 2.5.gigabytes.to_i)
        post "/load-test", params: { hosts: "300", data: "light", minutes: "60" }
        expect(LoadTestRun.count).to eq(0)
        post "/load-test", params: { hosts: "300", data: "light", minutes: "60", arrival: "offline" }
        expect(LoadTestRun.sole).to be_offline
      end

      it "refuses what the disk cannot take, with what would fit" do
        checked_in(disk_free_bytes: 11.gigabytes + 100.megabytes)
        post "/load-test", params: { hosts: "300", data: "realistic", minutes: "60", arrival: "offline" }
        expect(response).to have_http_status(:unprocessable_content)
        expect(LoadTestRun.count).to eq(0)
        expect(page.at_css(".need[role=alert]").text.squish).to eq("Not enough disk. 300 hosts with realistic data need 1.59 GB. This test can use 1.1 GB. Use light data (1.01 GB) Use 50 hosts")
        expect(page.at_css("button[type=submit].btn")["aria-disabled"]).to eq("true")
        get page.css(".need a").last["href"]
        expect(page.css("input[checked]").map { |input| input["value"] }).to eq(%w[other realistic offline 60])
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
        get "/load-test", params: { arrival: "offline" }
        expect(page.at_css(".need").text.squish).to include("Give it at least 4 GB")
        %w[/load-test /load-test/need].each do |path|
          get path, params: { arrival: "zzz" }
          expect(page.at_css(".need").text.squish).to include("Give it at least 6 GB")
        end
        checked_in(cores: 8)
        get "/load-test"
        expect(page.at_css(".need").text.squish).to eq("This server's size has changed. Run the Deploy workflow, so that load testing knows its new size.")
        checked_in
        post "/load-test", params: { hosts: "other", other_hosts: "50000", data: "light", minutes: "60" }
        expect(page.at_css(".need").text.squish).to eq("Choose from 1 to 10,000 hosts.")
        post "/load-test", params: { hosts: "5000", data: "light", minutes: "60", arrival: "together" }
        expect(page.at_css(".need").text.squish).to eq("All at once works with up to 1,000 hosts.")
        [ { data: "none" }, { arrival: "none" } ].each do |wrong|
          post "/load-test", params: { hosts: "300", data: "light", minutes: "60", **wrong }
          expect(response).to redirect_to("/load-test")
        end
        expect(LoadTestRun.count).to eq(0)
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
