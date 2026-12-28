require "rails_helper"

# The Load test tab (FR-S.8, mockups docs/mockups/load-test).
RSpec.describe "Load test tab", type: :request do
  before { host! dashboard_host }

  def turned(on)
    allow(Rails.configuration.x.load_test).to receive(:on).and_return(on)
  end

  def checked_in(at: Time.current, state: "ready", cores: 4)
    LoadTestCheckIn.record!({ state:, cores:, memory_bytes: 16.gigabytes, memory_free_bytes: 9.gigabytes, disk_bytes: 100.gigabytes, disk_free_bytes: 64.gigabytes })
    LoadTestCheckIn.update_all(received_at: at)
  end

  def text = Nokogiri::HTML(response.body).at_css("main").text.squish

  it "needs a signed-in operator" do
    get "/load-test"
    expect(response).to redirect_to("/sign_in")
  end

  context "when signed in" do
    before { sign_in_operator }

    it "says that load testing is turned off, and how to turn it on" do
      checked_in # left from when it was on
      get "/load-test"
      expect(text).to end_with("Load testing is turned off Turn it onIn GitHub, set the variable FLEET_LOAD_TEST to true.DeployRun the Deploy workflow.")
    end

    it "follows Agents in the menu, marked on its own page" do
      get "/load-test"
      links = Nokogiri::HTML(response.body).css("nav[aria-label=Main] a")
      expect(links.map(&:text).each_cons(2)).to include([ "Agents", "Load test" ])
      expect(links.select { |link| link["aria-current"] }.map(&:text)).to eq([ "Load test" ])
    end

    it "is ready while the container checks in" do
      turned(true)
      checked_in
      get "/load-test"
      expect(text).to end_with("Load testing is ready This server has 4 processor cores, 16 GB of memory and 64 GB of free disk. This version cannot start a test yet.")
      checked_in(cores: 1)
      get "/load-test"
      expect(text).to include("1 processor core,")
    end

    it "is not answering when nothing was heard for 30 seconds" do
      turned(true)
      checked_in(at: 29.seconds.ago)
      get "/load-test"
      expect(text).to include("Load testing is ready")
      checked_in(at: 4.minutes.ago)
      get "/load-test"
      expect(text).to end_with("Load testing is not answering. It was last heard from 4 minutes ago. If it does not come back, run the Deploy workflow again.")
      expect(text).not_to include("ready")
    end

    it "is not answering before the first check-in" do
      turned(true)
      get "/load-test"
      expect(text).to end_with("Load testing is not answering. It has not been heard from yet. If it does not come back, run the Deploy workflow again.")
    end

    it "is not ready when its container has a network" do
      turned(true)
      checked_in(state: "network")
      get "/load-test"
      expect(text).to end_with("Load testing has stopped itself. Its container has a network, which it must not have. Run the Deploy workflow again.")
    end
  end

  it "is off unless the deploy turned it on" do
    expect(Rails.configuration.x.load_test.on).to be(false)
  end
end
