require "rails_helper"

# What a host's Vulnerabilities tab loads when it is asked for, and the order of what it shows first (#651, owner decision
# 2026-12-28): no advisory of a closed row and no row of a closed Low risk or Ignorable is on the page; each is loaded by a
# lazy frame that checks what the page checks, has a plain link beside it, and keeps its address until what it shows changes.
RSpec.describe "Host vulnerabilities on demand", type: :request do
  let(:network) { [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } ] }
  let(:local) { [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" } ] }
  let(:medium) { [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" } ] }
  let(:packages) { [ [ "openssl", "3.5.0-1", "openssl" ], [ "bash", "5.2.37-2", "bash" ], [ "curl", "8.14.1-2", "curl" ], [ "zlib1g", "1.3-1", "zlib" ], [ "linux-libc-dev", "6.12.48-1", "linux" ] ] }
  let(:host) { debian_host(name: "Media server", packages:) }
  let(:tab) { "/hosts/#{host.id}/vulnerabilities" }

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
  end

  def words(node) = node&.xpath(".//text()")&.map(&:text)&.join(" ")&.squish
  def record(number, package, fixed: nil, severity: local) = osv_record(id: "DEBIAN-CVE-2026-#{number}", package:, fixed:, severity:, summary: "Example #{number}.")
  def cves(scope) = scope.css("tr.finding td:first-child").map { |cell| cell.text[/DEBIAN-CVE-2026-\d+/] }
  def rows(list) = page.css("##{list} tr.pkg-group th a:first-child").map { |link| link.text.split(":").first }
  def frames = page.css("turbo-frame")
  def load(address, id: "x") = get(address, headers: { "Turbo-Frame" => id })

  def scan(*records)
    import_advisories(*records, full: true)
    VulnerabilityMatcher.match!([ host.id ])
  end

  # openssl: one fix, critical. curl: one fix, medium. bash: two Low risk. linux-libc-dev: Ignorable.
  def example = scan(record(92_001, "openssl", fixed: "3.5.1-1", severity: network), record(92_002, "curl", fixed: "8.14.1-3", severity: medium), record(93_001, "bash"), record(93_002, "bash"), record(91_001, "linux"))

  context "when signed in", :signed_in do
    it "sends no advisory of a closed row, and each row's in a frame that loads when it is opened" do
      example
      get tab
      expect(page.css("tr.finding")).to be_empty
      expect(response.body).not_to include("DEBIAN-CVE-", "Example 9")
      expect(rows("fix_list")).to eq(%w[openssl curl])
      expect(words(page.at_css("#fix_list tr.pkg-group"))).to eq("openssl:amd64 CVE-2026-92001 Critical 3.5.0-1 Upgrade to 3.5.1-1 Debian has a fix 1") # the likeliest of its CVEs is named, closed too
      expect(frames.map { |frame| [ frame["loading"], frame["target"] ] }.uniq).to eq([ %w[lazy _top] ])
      expect(frames.map { |frame| frame["id"] }.uniq.size).to eq(4) # two rows, Low risk, and Ignorable

      frame = page.at_css("#fix_list details turbo-frame")
      expect(Rack::Utils.parse_query(URI(frame["src"]).query)).to match("list" => "fix", "package" => "openssl", "arch" => "amd64", "v" => /\A\h{12}\z/)
      load frame["src"], id: frame["id"]
      expect(response).to have_http_status(:ok)
      expect(page.at_css("header, nav, script")).to be_nil # the frame alone
      expect(page.at_css("turbo-frame")["id"]).to eq(frame["id"])
      expect(words(page.at_css("tr.finding"))).to include("DEBIAN-CVE-2026-92001", "Critical", "Fixed in 3.5.1-1", "Debian fixed it in 3.5.1-1; this host has 3.5.0-1. F1")
    end

    it "has a link beside each frame to the same findings, for a browser without JavaScript" do
      example
      get tab, params: { severity: "medium" }
      link = page.at_css("#fix_list details .on-demand-note a")
      expect(words(page.at_css("#fix_list details .on-demand-note"))).to eq("Loading the advisories… The advisories could not be loaded. Close this and open it again to retry. Open the package page")
      get link["href"]
      expect(words(page.at_css("#package_filters"))).to start_with("1 finding of the package's 1 matches: open and reopened, Fix available, package upgrades (F1, F2), architecture amd64, severity medium.")
      expect(page.text).to include("DEBIAN-CVE-2026-92002")

      get tab
      link = page.at_css("#low .on-demand-note a")
      expect([ words(link), link["href"] ]).to eq([ "Show Low risk", "#{tab}?bucket=low_risk#low" ])
      get link["href"]
      expect(words(page.at_css("#low_rules"))).to include("2 bash:amd64 (2)", "L2")
      expect(page.at_css("#low turbo-frame")).to be_nil # open, so with the page
    end

    it "shows the counts of Low risk and Ignorable, and loads their rows when they are opened" do
      example
      get tab
      expect(%w[low ign].map { |id| [ page.at_css("details##{id}").key?("open"), words(page.at_css("##{id} summary b.count")), page.at_css("##{id}_rules") ] })
        .to eq([ [ false, "2", nil ], [ false, "1", nil ] ])
      frame = page.at_css("#low turbo-frame")
      load frame["src"], id: frame["id"]
      expect(page.at_css("turbo-frame")["id"]).to eq("low_section")
      expect(words(page.at_css("#low_rules tbody tr"))).to include("L2", "2 bash:amd64 (2)")
      expect(page.at_css("#low_rules a")["href"]).to eq("#{tab}?rule=L2#low")
      expect(page.text).to include("Low risk is not \"safe\"")
      get tab, params: { severity: "critical" } # nothing in either matches, and the page says so without a frame
      expect([ words(page.at_css("#low_none")), words(page.at_css("#ign_none")), page.at_css("#low turbo-frame") ]).to eq([ "No findings in Low risk match.", "No findings in Ignorable match.", nil ])
    end

    it "carries every filter into the frames, so an opened row has what its row counts" do
      scan(record(93_001, "bash"), record(93_002, "bash", severity: medium), record(93_003, "bash", severity: network))
      get tab, params: { rule: "L2", severity: "high" }
      expect(words(page.at_css("#rule_list summary .when-closed"))).to eq("Show the 1 advisory")
      frame = page.at_css("#rule_list turbo-frame")
      expect(Rack::Utils.parse_query(URI(frame["src"]).query)).to include("list" => "rule", "rule" => "L2", "severity" => "high")
      load frame["src"], id: frame["id"]
      expect(cves(page)).to eq(%w[DEBIAN-CVE-2026-93001])
      get tab, params: { severity: "medium" }
      load page.at_css("#low turbo-frame")["src"]
      expect(words(page.at_css("#low_rules tbody tr"))).to include("1 bash:amd64 (1)")
    end

    it "draws the rows a text search opens with the page, the first #{HostTriageSections::NESTED_MAX} of each" do
      scan(*Array.new(27) { |i| record(93_100 + i, "bash", fixed: "9-1") }, record(92_001, "openssl"))
      get tab, params: { q: "bash" }
      row = page.at_css("#fix_list > tbody")
      expect([ row.at_css("details").key?("open"), row.at_css("turbo-frame"), cves(row).size ]).to eq([ true, nil, 25 ])
      expect(words(row.at_css("tr.more"))).to start_with("Open the package page : 2 more findings here match.")
      get row.at_css("tr.more a")["href"]
      expect(page.css("#package_findings tbody tr").size).to eq(2)
    end

    it "puts the known exploited first, then the high EPSS band, then severity, in the rows, under a row, in Needs attention and on the package page" do
      import_advisories(record(94_000, "openssl", fixed: "9-1", severity: network), record(94_001, "curl", fixed: "99-1", severity: medium), record(94_002, "bash", fixed: "9-1", severity: medium), # a row each
                        record(94_003, "curl", fixed: "99-1", severity: network), record(94_004, "bash", fixed: "9-1", severity: local),
                        record(96_000, "zlib", severity: network), record(96_001, "zlib", severity: medium), record(96_002, "zlib", severity: medium), full: true) # Needs attention
      import_kev(kev_file("CVE-2026-94001", "CVE-2026-96001"))
      import_epss(epss_file([ [ "CVE-2026-94002", "0.40000", "0.99000" ], [ "CVE-2026-96002", "0.40000", "0.99000" ] ])) # keeps the scores of the advisories there are
      VulnerabilityMatcher.match!([ host.id ])
      get_opened tab
      expect(rows("fix_list")).to eq(%w[curl bash openssl]) # known exploited, high EPSS, critical
      expect(cves(page.at_css("#fix_list > tbody:has(a[href$='package=curl'])"))).to eq(%w[DEBIAN-CVE-2026-94001 DEBIAN-CVE-2026-94003]) # medium before critical
      expect(cves(page.at_css("#fix_list > tbody:has(a[href$='package=bash'])"))).to eq(%w[DEBIAN-CVE-2026-94002 DEBIAN-CVE-2026-94004])
      expect(page.css("#attention_list tbody tr th").map { |cell| cell.text[/DEBIAN-CVE-2026-\d+/] }).to eq(%w[DEBIAN-CVE-2026-96001 DEBIAN-CVE-2026-96002 DEBIAN-CVE-2026-96000])

      stub_const("HostPackageFindings::PER_PAGE", 1)
      get "#{tab}/package", params: { package: "zlib1g" }
      pages = Array.new(3) do
        found = page.at_css("#package_findings tbody tr").text[/DEBIAN-CVE-2026-\d+/]
        following = page.at_css("#package_findings_pager a[rel=next]")
        get following["href"] if following
        found
      end
      expect(pages).to eq(%w[DEBIAN-CVE-2026-96001 DEBIAN-CVE-2026-96002 DEBIAN-CVE-2026-96000])

      stub_const("HostFindingGroups::PER_PAGE", 1)
      stub_const("HostAdvisoryGroups::PER_PAGE", 1)
      get tab
      expect(Rack::Utils.parse_query(URI(page.at_css("#fix_list_pager a[rel=next]")["href"]).query)["fix_after"]).to start_with("e1,1,0,1,0,0,2,curl")
      expect(Rack::Utils.parse_query(URI(page.at_css("#attention_list_pager a[rel=next]")["href"]).query)["attention_after"]).to eq("e1,3,DEBIAN-CVE-2026-96001")
      expect(words(page.at_css("#fix_list_pager .muted"))).to eq("1 package shown of 3. Known exploited first, then a high EPSS score, then worst severity.")
      get page.at_css("#fix_list_pager a[rel=next]")["href"]
      expect(rows("fix_list")).to eq(%w[bash])
      get page.at_css("#fix_list_pager a[rel=prev]")["href"]
      expect(rows("fix_list")).to eq(%w[curl])
    end

    it "leads a link from before the new order to the first page, and says so" do
      example
      { fix_after: "1,0,0,0,0,1,openssl,amd64", kernel_before: "1,0,0,0,0,1,openssl,amd64", attention_after: "1,0,DEBIAN-CVE-2026-92001" }.each do |name, cursor|
        get tab, params: { name => cursor }
        expect(response).to have_http_status(:ok)
        expect(words(page.at_css("##{name[/\A[a-z]+/]}_page_notice"))).to eq("The page link is not one this list wrote, so the first page is shown. Go to the first page")
        expect(rows("fix_list")).to eq(%w[openssl curl])
      end
      get "#{tab}/package", params: { package: "openssl", after: "1,2026-11-01T00:00:00.000000Z,DEBIAN-CVE-2026-92001,1" }
      expect(words(page.at_css("#package_page_notice"))).to start_with("The page link is not one this page wrote")
    end

    it "shows 10 rows a page in every section" do
      expect([ HostFindingGroups::PER_PAGE, HostAdvisoryGroups::PER_PAGE, HostTriageSections::NESTED_MAX ]).to eq([ 10, 10, 25 ])
    end

    it "keeps a frame's address while nothing it shows changed, and changes it when something did" do
      example
      addresses = -> { get(tab) && page.css("turbo-frame").to_h { |frame| [ frame["id"], frame["src"] ] } }
      before = addresses.call
      set_liveness(host, last_seen_at: 1.minute.from_now)
      expect(addresses.call).to eq(before) # a heartbeat, which refreshes the page
      openssl, = before.keys
      VulnerabilityFinding.where(host:, package: "openssl").update_all(updated_at: 1.minute.from_now)
      changed = addresses.call
      expect(changed.reject { |id, src| before[id] == src }.keys).to eq([ openssl ])
      HostVulnerabilityEvaluation.where(host:).update_all(updated_at: 1.minute.from_now) # what every reason is made from
      expect(addresses.call.values & changed.values).to eq([])
    end

    it "changes every address when a decision is recorded" do
      example
      get tab
      before = frames.map { |frame| frame["src"] }
      advisory = Advisory.find_by!(advisory_id: "DEBIAN-CVE-2026-93001")
      FindingDecision.create!(host:, advisory:, kind: "accepted", reason: "An example reason.", expires_on: 30.days.from_now, created_by: Operator.first, evidence: {})
      get tab
      expect(frames.map { |frame| frame["src"] } & before).to eq([])
    end

    it "says when a row has nothing left in it, in the frame that asked" do
      example
      get tab
      row, = frames.to_a
      section = page.at_css("#low turbo-frame")
      report_packages(host, [ packages.last ])
      VulnerabilityMatcher.match!([ host.id ])
      load row["src"], id: row["id"]
      expect([ response.status, page.at_css("turbo-frame")["id"] ]).to eq([ 200, row["id"] ])
      expect(words(page)).to eq("This row's findings changed since the page was loaded, and none are left in it. Reload the page to see where they are.")
      load section["src"], id: section["id"]
      expect(words(page)).to eq("This section's findings changed since the page was loaded, and none are left in it. Reload the page to see where they are.")
    end

    it "opens the resolved and the not-triaged rows in the same way" do
      example
      VulnerabilityFinding.where(host:, package: "curl").update_all(state: "resolved", resolution: "fixed", resolved_at: Time.current, bucket: nil, bucket_rule: nil, kev: nil)
      VulnerabilityFinding.where(host:, package: "bash").update_all(bucket: nil, bucket_rule: nil, kev: nil)
      get tab, params: { state: "all" }
      expect(response.body).not_to include("DEBIAN-CVE-")
      get_opened tab, params: { state: "all" }
      expect(cves(page.at_css("#resolved_list"))).to eq(%w[DEBIAN-CVE-2026-92002])
      expect(cves(page.at_css("#untriaged_list"))).to match_array(%w[DEBIAN-CVE-2026-93001 DEBIAN-CVE-2026-93002])
    end

    it "answers only for a list, a row and a host there are, and leads a visit of the address itself to the tab" do
      example
      row = { list: "fix", package: "openssl", arch: "amd64" }
      [ row.merge(list: "x"), row.merge(package: ""), row.merge(arch: "a,b"), row.merge(package: "a b"), row.merge(list: "rule"), row.merge(list: "rule", rule: "F1") ].each do |params|
        get "#{tab}/advisories", params:, headers: { "Turbo-Frame" => "x" }
        expect(response).to have_http_status(:not_found), params.inspect
      end
      get "#{tab}/rules", params: { bucket: "fix" }, headers: { "Turbo-Frame" => "x" }
      expect(response).to have_http_status(:not_found)
      get "/hosts/0/vulnerabilities/advisories", params: row, headers: { "Turbo-Frame" => "x" }
      expect(response).to have_http_status(:not_found)
      get "#{tab}/advisories", params: row.merge(severity: "high", q: "ssl")
      expect(response).to redirect_to("#{tab}?q=ssl&severity=high")
      get "#{tab}/rules", params: { bucket: "low_risk" }
      expect(response).to redirect_to("#{tab}?bucket=low_risk")
    end

    it "refuses another format than HTML at both addresses, however it is asked for" do
      example
      { "advisories" => { list: "fix", package: "openssl", arch: "amd64" }, "rules" => { bucket: "low_risk" } }.each do |action, params|
        [ { "Turbo-Frame" => "x" }, {} ].each do |headers|
          get "#{tab}/#{action}.json", params:, headers: headers
          expect([ action, response.status ]).to eq([ action, 406 ])
          get "#{tab}/#{action}", params: params.merge(format: "json"), headers: headers
          expect([ action, response.status ]).to eq([ action, 406 ])
          get "#{tab}/#{action}.nonsense", params:, headers: headers
          expect([ action, response.status ]).to eq([ action, 406 ])
          get "#{tab}/#{action}", params:, headers: headers.merge("Accept" => "application/json")
          expect([ action, response.status ]).to eq([ action, 406 ])
        end
        [ "text/html, application/xhtml+xml", "*/*" ].each do |accept| # Turbo's own; and any format, as curl or a plain fetch asks
          get "#{tab}/#{action}", params:, headers: { "Turbo-Frame" => "x", "Accept" => accept }
          expect([ action, accept, response.status, response.media_type ]).to eq([ action, accept, 200, "text/html" ])
          expect(page.at_css("turbo-frame table")).not_to be_nil
        end
      end
    end

    it "reads no EPSS band where every finding listed is known exploited" do
      example
      VulnerabilityFinding.where(host:, package: %w[openssl bash]).update_all(kev: true)
      bands = lambda do |path|
        sql = []
        ActiveSupport::Notifications.subscribed(->(*, payload) { sql << payload[:sql] }, "sql.active_record") { load path }
        expect(response).to have_http_status(:ok)
        sql.count { |statement| statement.include?("e.band = 'high'") }
      end
      row = "advisories?list=fix&package=openssl&arch=amd64"
      expect([ tab, "#{tab}/#{row}", "#{tab}/package?package=openssl" ].map(&bands)).to eq([ 1, 1, 1 ])
      expect([ "#{tab}?signal=kev", "#{tab}?signal=kev&state=all", "#{tab}/#{row}&signal=kev", "#{tab}/package?package=openssl&signal=kev" ].map(&bands)).to eq([ 0, 0, 0, 0 ])
      get tab, params: { signal: "kev" }
      expect(rows("fix_list")).to eq(%w[openssl])
    end

    it "sends the same statements for an opened row of few findings and of many, from the replica" do
      scan(record(93_001, "bash", fixed: "9-1"))
      statements = lambda do |path|
        sql = []
        counter = ->(*, payload) { sql << [ payload[:sql], ApplicationRecord.current_role ] unless payload[:name] == "SCHEMA" || payload[:sql].match?(/\A(SET|BEGIN|COMMIT|ROLLBACK)\b/) }
        ActiveSupport::Notifications.subscribed(counter, "sql.active_record") { load path }
        expect(response).to have_http_status(:ok)
        sql
      end
      paths = [ "#{tab}/advisories?list=fix&package=bash&arch=amd64", "#{tab}/rules?bucket=low_risk" ]
      few = paths.map { |path| statements.call(path).size }
      import_advisories(*Array.new(40) { |i| record(93_100 + i, "bash", fixed: (i.even? ? "9-1" : nil)) })
      VulnerabilityMatcher.match!([ host.id ])
      many = paths.map { |path| statements.call(path) }
      expect(many.map(&:size)).to eq(few)
      expect(many.flatten(1).select { |sql, _| sql.include?("vulnerability_findings") }.map(&:last).uniq).to eq([ :reading ])
    end
  end

  it "sends a signed-out request for a frame to the sign-in page, and the operator to the tab afterwards" do
    path = "#{tab}/advisories?list=fix&package=openssl&arch=amd64&severity=high"
    get path, headers: { "Turbo-Frame" => "x" }
    expect(response).to redirect_to("/sign_in")
    sign_in_operator
    get path
    expect(response).to redirect_to("#{tab}?severity=high")
  end
end
