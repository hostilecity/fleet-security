require "rails_helper"

# The side navigation (UX-SHELL, FR-6.1): every dashboard page is in or under one of its entries, and it links to nothing
# that does not exist.
RSpec.describe "Side navigation", :signed_in, type: :request do
  # Pages outside the navigation on purpose: signed out, public, or not a page.
  pages_outside = {
    "sessions#new" => "the sign-in page", "sessions#create" => "Google's answer", "sessions#failure" => "Google's answer",
    "pages#privacy" => "public, linked from the sign-in page", "tasks#output" => "a text file",
    "evaluation_runs#progress" => "a fragment of other pages", "exports#progress" => "a fragment of Exports", "load_test/fleet#show" => "the simulated fleet, with a menu of its own"
  }.freeze
  let(:outside) { pages_outside }

  def entries = NavigationHelper::NAVIGATION.flat_map(&:entries)

  def dashboard_pages
    Rails.application.routes.routes.filter_map do |route|
      controller, action = route.defaults.values_at(:controller, :action)
      next unless controller && action && route.verb == "GET"
      next if controller.start_with?("api/", "operator_api/", "rails/", "turbo/", "active_storage/", "action_mailbox/") || controller == "health"

      "#{controller}##{action}"
    end.uniq
  end

  it "has one entry for every dashboard page" do
    pages = dashboard_pages
    expect(pages).to include("hosts#index", "rollouts#confirm_halt", "failed_jobs#index")
    expect(outside.keys - pages).to be_empty
    covered = (pages - outside.keys).to_h do |page|
      controller = page.split("#").first
      [ page, entries.count { |entry| entry.covers.intersect?([ controller, page ]) } ]
    end
    expect(covered.reject { |_, count| count == 1 }).to eq({})
  end

  it "covers only controllers that exist" do
    controllers = Rails.application.routes.routes.filter_map { |route| route.defaults[:controller] }.uniq
    expect(entries.flat_map(&:covers).map { |cover| cover.split("#").first } - controllers).to be_empty
  end

  it "groups its links, each of which opens with its own entry marked and one level-one heading" do
    get "/"
    nav = page.at_css("nav[aria-label=Main]")
    groups = nav.css("ul").map { |ul| [ ul["aria-labelledby"] && page.at_css("##{ul["aria-labelledby"]}").text, ul.css("a").map(&:text) ] }
    expect(groups).to eq([ [ nil, %w[Overview Hosts] ], [ "Risk", %w[Findings CVEs Decisions] ], [ "Compliance", %w[Results Rules Exceptions] ],
                           [ "Operations", [ "Tasks", "Agents", "Load test" ] ], [ "Administration", [ "Data sources", "Alerts", "Audit log", "Settings" ] ] ])
    nav.css("a").to_h { |a| [ a.text, a["href"] ] }.each do |label, path|
      get path
      expect(response).to have_http_status(:ok), path
      expect(page.css("nav[aria-label=Main] a[aria-current=page]").map(&:text)).to eq([ label ]), path
      expect(page.css("h1").size).to eq(1), path
    end
  end

  it "keeps the entry marked on the pages under it, with a trail back to it" do
    host = create(:host, :active, name: "Media server")
    { "/hosts/#{host.id}/packages" => "Hosts", "/rules/new" => "Rules", "/settings/second-factor" => "Settings", "/risk/decisions" => "Decisions", "/jobs/failed" => "Settings" }.each do |path, label|
      get path
      expect(page.css("nav[aria-label=Main] a[aria-current=page]").map(&:text)).to eq([ label ]), path
    end
    get "/hosts/#{host.id}/packages"
    expect(page.css("nav[aria-label=Breadcrumb] a").map { |a| [ a.text, a["href"] ] }).to eq([ [ "Hosts", "/hosts" ] ])
  end

  # The issue's first criterion: every page to read or to start from. Pages of one record are reached from its list, and a
  # step or a confirmation from the page it follows, which is named here.
  it "leads to every page of its own in at most two steps" do
    steps = {
      "/hosts/retire-likely-terminated" => "hosts ticked in the list", "/hosts/tags" => "hosts ticked in the list", "/tasks/new/parameters" => "a step of New task", "/tasks/new/targets" => "a step of New task",
      "/tasks/new/confirm" => "a step of New task", "/agents/rollouts/new" => "the start form's confirmation", "/data-sources/refresh" => "Refresh now, while a feed can be refreshed",
      "/settings/second-factor/setup" => "from Your second factor", "/settings/second-factor/recovery-codes/new" => "from Your second factor, once set up",
      "/settings/deadlines/turn-off" => "the button on Deadlines, once they are set",
      "/load-test/need" => "a fragment of Load test", "/load-test/fleet" => "from a running load test",
      "/settings/service-credentials/new" => "the button on Service credentials", "/compliance/exceptions/effect" => "a part of the exception form",
      "/compliance/hosts" => "All hosts on Compliance results, once there is one",
      "/alerts/destinations/new" => "the button on Destinations"
    }
    fixed = Rails.application.routes.routes.filter_map do |route|
      path = route.path.spec.to_s.delete_suffix("(.:format)")
      path if route.verb == "GET" && dashboard_pages.include?("#{route.defaults[:controller]}##{route.defaults[:action]}") && path.exclude?(":") &&
              outside.exclude?("#{route.defaults[:controller]}##{route.defaults[:action]}")
    end
    enrol_second_factor(operator) # New task is offered only with one
    paths = ->(links) { links.map { |a| a["href"].to_s[/\A[^?#]*/] } }
    get "/"
    first = paths.(page.css("nav[aria-label=Main] a"))
    second = first.flat_map do |path|
      get path
      paths.(page.css("main a"))
    end
    expect(fixed).to include("/", "/hosts", "/jobs/failed", "/settings/tasks")
    expect(fixed - first - second - steps.keys - [ "/onboard" ]).to eq([]) # /onboard: from the installer's link, and from Hosts while a VM waits
  end

  it "is not shown to a signed-out visitor" do
    delete "/sign_out"
    %w[/sign_in /privacy].each do |path|
      get path
      expect(page.css("nav[aria-label=Main], .rail, .skip-link")).to be_empty, path
      expect(page.at_css("header .brand").text).to eq("Fleet Security"), path
    end
  end
end
