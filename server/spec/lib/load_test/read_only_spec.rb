require "rails_helper"
require Rails.root.join("lib/load_test/read_only").to_s

# The dashboard of a test's copy (FR-S.8, docs/backlog/specs/lt-sim-dash.md), as config.ru runs it in the load test's container.
RSpec.describe LoadTest::ReadOnly do
  let(:pair) { UNIXSocket.pair }
  let(:copy) do
    stub_const("ENV", ENV.to_h.merge("LOAD_TEST_COPY" => "1"))
    Rack::Builder.parse_file(Rails.root.join("config.ru").to_s)
  end
  let(:root) { "/load-test/fleet" }

  before { load_test_operator }

  after { pair.each(&:close) }

  def ask(path, method: "GET", socket: pair.first, **env)
    Rack::MockRequest.new(copy).request(method, "http://anything#{path}", "puma.socket" => socket, "HTTP_USER_AGENT" => "Mozilla/5.0 Chrome/140.0.0.0", **env)
  end

  def parsed(answer) = Nokogiri::HTML5(answer.body)

  def fleet_with_everything
    host = debian_host(name: "sim-0000001")
    record_inventory(host)
    record_config(host)
    import_advisories(osv_record)
    task = create_task
    [ host, task ]
  end

  it "is only in the load test's container: elsewhere config.ru runs the app itself" do
    expect(Rack::Builder.parse_file(Rails.root.join("config.ru").to_s)).to be(Rails.application)
    expect(copy).to be_a(Rack::URLMap)
    expect([ "/", "/settings", "/api/v1/heartbeat", "/load-test/check-in", "/load-test/fleets" ].map { |path| ask(path).status }.uniq).to eq([ 404 ])
  end

  it "answers GET only, and on its Unix socket only" do
    %w[POST PUT PATCH DELETE HEAD OPTIONS].each { |method| expect(ask("#{root}/", method:)).to have_attributes(status: 404, body: ""), method }
    expect(ask("#{root}/", socket: nil)).to have_attributes(status: 404, body: "")
    expect(ask("#{root}/").status).to eq(200)
  end

  it "leaves the app's own pages, sign-in and layout as they are", type: :request do
    copy
    host! dashboard_host
    get "/", headers: { "HTTP_LOAD_TEST.VIEWER" => "1", "Load-Test-Viewer" => "1" } # as Puma names what a client sends
    expect(response).to redirect_to("/sign_in")
    sign_in_operator
    get "/"
    expect(page.at_css("header.bar.simulated")).to be_nil
    expect(page.at_css("nav a[href='/settings']")).to be_present
  end

  # Every page of the app is on the list or says that it is not available, so a new one is not shown by accident.
  it "shows the pages on its list and no other" do
    paths = Rails.application.routes.routes.select { |route| route.verb.blank? || route.verb.include?("GET") }
      .to_h { |route| [ route.path.spec.to_s.sub("(.:format)", "").sub("(/*path)", "/x").gsub(/[:*]\w+/, "1"), "#{route.defaults[:controller]}##{route.defaults[:action]}" ] }
    expect(paths.size).to be > 80
    paths.each do |path, page|
      expect(described_class.page?(path)).to be(described_class::PAGES.include?(page)), "#{path} #{page}"
      next if described_class::PAGES.include?(page)

      expect(ask(root + path)).to have_attributes(status: 403, body: ""), path
    end
    expect(described_class::PAGES - paths.values).to eq([])
  end

  it "shows them to the operator whom the fill made, the main part only" do
    answer = ask("#{root}/")
    expect(parsed(answer).at_css("body").element_children.map(&:name)).to eq([ "main" ])
    expect(parsed(answer).at_css("h1").text).to eq("Overview")
    expect(answer.headers["content-length"]).to eq(answer.body.bytesize.to_s)
  end

  it "passes on what is no page: a host that is not there" do
    expect(ask("#{root}/hosts/999999").status).to eq(404)
  end

  # Follows every link from the menu on.
  it "has no form but GET ones, no script, and no link that leads elsewhere, on any page, and passes the real server's filter whole" do
    host, task = fleet_with_everything
    todo = [ "#{root}/", "#{root}/hosts", "#{root}/cves", "#{root}/cves/CVE-2020-1234", "#{root}/compliance/hosts", "#{root}/tasks/#{task.id}", "#{root}/hosts/#{host.id}/config", "#{root}/hosts/#{host.id}/packages", "#{root}/hosts/#{host.id}/vulnerabilities" ]
    seen = {}
    while (path = todo.shift)
      next if seen.key?(path.split("?").first) || seen.size > 60

      answer = ask(path)
      main = parsed(answer).at_css("main")
      seen[path.split("?").first] = answer.status
      expect(answer.status).to eq(200), path
      expect(main.css("script, turbo-cable-stream-source, [src]")).to be_empty, path
      expect(main.css("form").map { |form| [ form["method"], form["action"][/\A#{root}/] ] }.uniq - [ [ "get", root ] ]).to eq([]), path
      expect(main.css("button").reject { |button| button.ancestors("form").any? }).to eq([]), path
      links = parsed(answer).css("a[href]").map { |link| link["href"] }.grep_v(/\A[#?]/)
      # And the real server takes over all of it: no element and no word is lost (Markup).
      kept = Nokogiri::HTML5("<main>#{LoadTest::Markup.of(answer.body).first}</main>").at_css("main")
      expect([ kept.css("*").map(&:name).tally, kept.text.squish ]).to eq([ main.css("*").map(&:name).tally.except("turbo-frame"), main.text.squish ]), path
      expect(kept.css("*").flat_map { |node| node["class"].to_s.split }.tally).to eq(main.css("*").flat_map { |node| node["class"].to_s.split }.tally), path
      expect(links.reject { |link| link.start_with?("#{root}/") && described_class.page?(link.delete_prefix(root).split(/[?#]/).first) }).to eq([]), path
      todo.concat(links.map { |link| link.split("#").first })
    end
    expect(seen.size).to be > 15
  end

  it "keeps a list that a form is around, without its boxes and buttons, and no empty disclosure" do
    fleet_with_everything
    main = parsed(ask("#{root}/hosts")).at_css("main")
    row = main.at_css("table.fleet tbody tr[id^=row_host_]")
    expect([ row.at_css("a.name").text, row.at_css("a.name")["href"][/\A#{root}\/hosts\/\d+\z/] ]).to match([ "sim-0000001", be_present ])
    expect(main.css("table.fleet input, table.fleet button, .pick, .bulk, #columns, #density, #save_view")).to be_empty
    expect(main.css("table.fleet thead th").size).to eq(row.element_children.size)
    expect(main.css("#filters select").map { |field| field["name"] }).to eq(%w[exposure status findings work distribution baseline tag health sort])
  end

  it "takes out what asks an operator to set this server up, with its heading" do
    fleet_with_everything
    ids = described_class::SETTING_UP
    views = Rails.root.glob("app/views/**/*.erb").map(&:read).join
    expect(ids.reject { |id| views.include?(%(id="#{id}")) || views.include?(%("#{id}")) }).to eq([])
    text = %w[/ /hosts /tasks /agents /data-sources /risk].map { |path| parsed(ask(root + path)).at_css("main").text }.join(" ")
    expect(text).not_to match(/advisory refresh is off\.\s+No feed is configured on the server, so|second factor|release key is configured|Import a release\b(?! from)|Upload an advisory|Start a rollout/)
  end

  it "keeps the words of a link it takes out, but not a button's, and the fields of a form it takes out go with it" do
    html = <<~HTML
      <main><p>See <a href="/settings">Settings</a> or <a href="#{root}/risk#top">Risk</a> <a href="#here">here</a>.</p><a class="btn quiet" href="#{root}/tasks/new">New task</a>
      <h2>Change</h2><form id="f" action="#{root}/hosts" method="post"><button>Save</button></form><input form="f"><form action="#{root}/tasks/new"><button>New</button></form>
      <form action="#{root}/tasks"><button>Apply</button></form><button>Print</button></main>
    HTML
    main = Nokogiri::HTML5(described_class.new(nil).send(:tidy, html)).at_css("main")
    expect(main.text.squish).to eq("See Settings or Risk here. Apply")
    expect(main.css("a").map { |link| link["href"] }).to eq([ "#{root}/risk#top", "#here" ])
    expect(main.css("form, input, h2").map(&:name)).to eq([ "form" ])
  end
end
