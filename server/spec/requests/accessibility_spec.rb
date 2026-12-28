require "rails_helper"

# Keyboard and screen reader use of the dashboard's shell (UX assessment, UX-SHELL).
RSpec.describe "Dashboard layout accessibility", :signed_in, type: :request do
  it "starts every page with a skip link to the main content, past the navigation" do
    get "/"
    link = page.at_css("body a")
    expect(link.text).to eq("Skip to content")
    expect(link["href"]).to eq("#main")
    expect(page.at_css("main#main")["tabindex"]).to eq("-1")
    expect(page.css("body a, body main").map(&:name).index("main")).to be > page.css("nav[aria-label=Main] a").size
  end

  it "has one header, one main navigation, and one main landmark, and starts its headings at the page's own" do
    get "/audit"
    expect(page.css("body header.rail").size).to eq(1)
    expect(page.css("main").size).to eq(1)
    expect(page.css("nav").map { |nav| nav["aria-label"] }).to eq([ "Main", "Pages" ]) # each named, none twice
    expect(page.at_css("h1, h2, h3")).to have_attributes(name: "h1", text: "Audit log")
  end

  # The templates' own headings are checked in spec/lint/page_headers_spec.rb; these render the step-up box inside a page.
  it "never skips a heading level on a confirmation, and gives it a trail" do
    enrol_second_factor(operator)
    host = task_host(name: "Media server")
    host.update_columns(first_seen_at: 1.day.ago)
    task = create_task(host)
    batch = create_task_batch([ host, task_host ]).batch
    { "/hosts/#{host.id}/retire" => %w[Hosts Media\ server], "/hosts/#{host.id}/reenroll" => %w[Hosts Media\ server], "/tasks/#{task.id}/cancel" => [ "Tasks", "Task ##{task.id}" ],
      "/tasks/batches/#{batch.id}/cancel" => [ "Tasks", "Batch #{batch.id}" ] }.each do |path, trail|
      get path
      expect(response).to have_http_status(:ok), path
      levels = page.css("h1, h2, h3, h4").map { |heading| heading.name[1].to_i }
      expect(levels.first).to eq(1), path
      expect(levels.each_cons(2).select { |a, b| b > a + 1 }).to eq([]), path
      expect(page.css("nav[aria-label=Breadcrumb] a").map(&:text)).to eq(trail), path
      expect(page.at_css("[role=dialog]")).to be_nil, path
    end
  end

  it "names every icon with the word beside it" do
    get "/"
    expect(page.css("svg").map { |svg| svg["aria-hidden"] }.uniq).to eq([ "true" ])
    expect(page.css("nav[aria-label=Main] a").map { |a| a.text.strip }).to all(be_present)
  end

  # Below 900 pixels the navigation is behind a native disclosure, so it opens with the keyboard and without a script. The
  # server renders it closed; keep-open stops a live refresh from closing an open one (its own spec runs Turbo's morph code).
  it "renders the narrow menu and the account menu as disclosures that stay open through live refreshes" do
    get "/"
    menus = page.css("header.rail details")
    expect(menus.map { |menu| [ menu["id"], menu["open"] ] }).to eq([ [ "menu", nil ], [ "account", nil ] ])
    menus.each do |menu|
      expect(menu["data-controller"].split).to eq(%w[keep-open menu]) # menu: closed again on a page Turbo brings back
      expect(menu["data-action"].split).to include("turbo:before-morph-attribute->keep-open#protect")
    end
    expect(menus.first.at_css("summary").text).to eq("Menu")
    expect(menus.first.xpath("following-sibling::*").map { |node| node["class"] }).to eq(%w[nav rail-foot])
    expect(menus.last.at_css("form[action='/sign_out'] button").text).to eq("Sign out")
  end

  it "sets the theme by one attribute, light until operators can choose (UX-DARK)" do
    get "/"
    expect(page.at_css("html")["data-theme"]).to eq("light")
    expect(response.body).not_to match(/ style=/)
  end
end
