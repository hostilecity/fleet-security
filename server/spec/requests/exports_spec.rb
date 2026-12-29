require "rails_helper"

# The Export buttons and an operator's exports (EXPORT-CSV #556, FR-6.7, FR-S.4).
RSpec.describe "Exports", :signed_in, type: :request do
  include ActiveJob::TestHelper

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  def words(node) = node.text.squish
  def listed = page.css("#exports_table tbody tr").map { |row| row.css("td").map { |cell| words(cell) } }

  # What a page's Export button would send for a format.
  def button(file_format = "csv")
    form = page.at_css("form#export_#{file_format}")
    form && form.css("input[type=hidden]").to_h { |input| [ input["name"], input["value"] ] }.except("authenticity_token")
  end

  describe "the button" do
    let(:rules) { compliance_rules(1) }
    let(:host) { enrolled_host(name: "Web").first.tap { |host| cis_results!(host, rules["high"].first => "fail") } }

    it "sends the page's filters" do
      host
      findings!(host, "low")
      get "/compliance"
      expect(button).to eq("kind" => "cis_results", "file_format" => "csv")
      expect(page.css("#export .pop-menu button").map { |b| words(b) }).to eq([ "CSV", "JSON Lines" ])
      get "/compliance/hosts?q=we&cis=high&sort=name"
      expect(button("jsonl")).to eq("kind" => "cis_results", "file_format" => "jsonl", "filters[q]" => "we", "filters[cis]" => "high")
      get "/hosts?q=we&vulns=low&sort=name"
      expect(button).to eq("kind" => "hosts", "file_format" => "csv", "filters[q]" => "we", "filters[findings]" => "low", "filters[sort]" => "name")
      get "/hosts?q=none"
      expect(button).to be_nil
      get "/audit?action=host.edited"
      expect(button).to eq("kind" => "audit_log", "file_format" => "csv", "filters[action]" => "host.edited")
      get "/risk"
      expect(button).to eq("kind" => "findings", "file_format" => "csv")
      get "/hosts/#{host.id}/vulnerabilities?severity=low"
      expect(button).to eq("kind" => "host_findings", "file_format" => "csv", "filters[host_id]" => host.id.to_s, "filters[severity]" => "low")
      get "/hosts/#{host.id}/vulnerabilities?state=resolved"
      expect(button).to be_nil
      CisExceptions.record!(rule: rules["high"].first, actor: operator, params: { host_id: host.id, reason: "It is what this host is for.", expires_on: (Date.current + 5).iso8601 }, stepped_up: true)
      get "/compliance/exceptions?rule=#{rules['high'].first.id}"
      expect(button).to eq("kind" => "exceptions", "file_format" => "csv", "filters[rule]" => rules["high"].first.id.to_s)
      get "/compliance/exceptions?view=ended"
      expect(button).to be_nil
    end

    it "is on a CVE's page with the list it shows" do
      host
      import_advisories(osv_record(id: "DEBIAN-CVE-2099-0001", fixed: "3.5.1-1"), full: true)
      get "/cves/CVE-2099-0001"
      expect(words(page.at_css("#export > summary"))).to eq("Export hosts")
      expect(button).to eq("kind" => "cve_hosts", "file_format" => "csv", "filters[cve]" => "CVE-2099-0001", "filters[hosts]" => "not_known")
    end
  end

  it "makes an export and lists it until it can be downloaded" do
    create(:host, name: "Web")
    get "/exports"
    expect(words(page.at_css("#no_exports"))).to start_with("No exports.")
    post "/exports", params: { kind: "hosts", file_format: "csv", filters: { status: "pending", unknown: "x" } }
    expect(response).to redirect_to("/exports")
    get "/exports"
    expect(listed.sole).to match([ "HostsAgent: Pending enrollment", /UTC\z/, "", "Waiting to start" ])
    expect(page.at_css("[data-controller=evaluation-progress]")["data-evaluation-progress-url-value"]).to eq("/exports/progress?tick=1")
    perform_enqueued_jobs(only: ExportJob)
    get "/exports/progress?tick=1"
    expect(page.at_css("turbo-frame#exports")).to be_present
    expect(page.at_css("[data-controller=evaluation-progress]")).to be_nil
    expect(listed.sole.values_at(2, 3)).to match([ "1 host", /\ADownload CSV.* Bytes, until/ ])
    get page.at_css("#exports_table a")["href"], headers: { "Accept-Encoding" => "gzip, br" }
    expect(response).to have_http_status(:ok)
    expect(response.headers).to include("content-type" => "text/csv; charset=utf-8; header=present", "content-encoding" => "gzip", "cache-control" => "no-store", "content-length" => response.body.bytesize.to_s)
    expect(response.headers["content-disposition"]).to match(/\Aattachment; filename="hosts-filtered-\d{4}-\d\d-\d\d-\d{4}Z\.csv"/)
    expect(Zlib.gunzip(response.body)).to start_with("host_id,host,hostname").and include(%("Web"))
    entry = AuditEntry.where(action: "export.downloaded").sole
    expect(entry).to have_attributes(actor_id: operator.id, changeset: { "export" => "Hosts", "records" => 1 })
    get "/audit?action=export.requested"
    expect(words(page.at_css("table.audit tbody tr"))).to include("Export requested", "Export #{Export.sole.id}", "Export Hosts", "Format csv", "Filters Agent: Pending enrollment")
  end

  it "gives a client that does not take gzip the text" do
    export = export!("hosts", operator:, file_format: "csv")
    get "/exports/#{export.id}/download"
    expect(response.headers["content-encoding"]).to be_nil
    expect(response.body).to eq("#{Exports::Hosts::COLUMNS.join(',')}\r\n")
    expect(response.headers["content-length"]).to eq(response.body.bytesize.to_s)
  end

  it "shows hostile text from a host and a filter as text" do
    hostile = %(</td><script>alert(1)</script>)
    host = enrolled_host(name: hostile).first
    export!("host_findings", { host_id: host.id, q: hostile }, operator:)
    [ "/exports", "/exports/progress" ].each do |path|
      get path
      expect(page.css("#exports_table script")).to be_empty
      expect(listed.sole.first).to eq("Open findings on #{hostile}Search: #{hostile}")
      expect(page.at_css("#exports_table a")["aria-label"]).to include(hostile)
    end
    get page.at_css("#exports_table a")["href"]
    expect(response.headers["content-disposition"]).to match(/filename="findings-td-script-alert-1-script-open-filtered-incomplete-[\dZ-]+\.jsonl"/)
  end

  it "says what a file cannot" do
    names = %w[Ann Ben Cy Di Ed].map { |name| enrolled_host(name:).first && name }
    old = enrolled_host(name: "Summer").first
    vulns_evaluated!(old)
    export!("findings", operator:)
    get "/exports"
    expect(listed.sole.last).to include("Ann, Ben, Cy, and 2 more hosts are not evaluated, so what is open on them now is not known.", "Summer is silent for over a day, so the file has it as last known.")
    expect(names.size).to eq(5)
    get "/exports"
    expect(page.at_css("#exports_table a")["href"]).to end_with("/download")
  end

  # R1 of the re-check of #639.
  it "counts the findings apart from the rows of hosts after them, on the page and in the audit log" do
    web, dated = enrolled_host(name: "Web").first, enrolled_host(name: "Dated").first
    [ web, dated ].each { |host| vulns_evaluated!(host) }
    heard!(web, dated)
    findings!(web, "low", "high")
    HostPackageSet.where(host: dated).update_all(received_at: 4.days.ago)
    export = export!("findings", operator:)
    expect(export_rows(export).size).to eq(3)
    get "/exports"
    expect(listed.sole[2]).to eq("2 findingsand 1 host not fully known")
    expect(listed.sole[3]).to include("Dated has a package report older than 3 days, so the file has it as last known.")
    get "/exports/#{export.id}/download"
    expect(AuditEntry.where(action: "export.downloaded").sole.changeset).to eq("export" => "Open findings", "records" => 2, "hosts_not_fully_known" => 1)
    get "/audit?action=export.downloaded"
    expect(words(page.at_css("table.audit tbody tr"))).to include("Records 2", "Hosts not fully known 1")
  end

  it "says that a host has sent no package report yet, not that it is old" do
    fresh = enrolled_host(name: "Fresh").first
    HostLiveness.find_or_initialize_by(host_id: fresh.id).update!(liveness_status: "online", last_seen_at: Time.current)
    export!("hosts", operator:)
    get "/exports"
    expect(listed.sole.last).to include("Fresh has sent no package report yet, so its packages are not known.")
    expect(listed.sole.last).not_to include("older than")
  end

  it "does not offer an export of a filter that cannot be applied, and refuses one, saying why" do
    host = enrolled_host(name: "Quiet").first
    vulns_evaluated!(host)
    findings!(host, "critical", rule: "F1")
    get "/hosts/#{host.id}/vulnerabilities"
    expect(button).to be_present
    get "/hosts/#{host.id}/vulnerabilities?signal=listening"
    expect(page.at_css("#listening_unknown")).to be_present
    expect(page.at_css("#export")).to be_nil
    post "/exports", params: { kind: "host_findings", file_format: "csv", filters: { host_id: host.id, signal: "listening" } }
    follow_redirect!
    expect(response.body).to include("Nothing was exported: a filter cannot be applied now")
    expect(listed).to eq([])
  end

  it "says when the server's space for exports is full" do
    allow(Exports).to receive(:storage).and_return(0)
    post "/exports", params: { kind: "hosts", file_format: "csv" }
    follow_redirect!
    expect(response.body).to include("space for exports is full")
  end

  it "takes a filter with a NUL or broken text as the text around it" do
    post "/exports", params: { kind: "hosts", file_format: "csv", filters: { q: "a\u0000b" } }
    expect(Export.sole.conditions).to eq([ "Search: ab" ])
  end

  it "shows and gives an export to no other operator" do
    other = export!("hosts", operator: create(:operator))
    get "/exports"
    expect(listed).to eq([])
    get "/exports/#{other.id}/download"
    expect(response).to have_http_status(:not_found)
    expect(AuditEntry.where(action: "export.downloaded")).to be_empty
  end

  it "gives no file that is unfinished, over its day, or gone from a restored backup" do
    export = export!("hosts", operator:)
    unfinished = Exports.request!(kind: "hosts", file_format: "csv", filters: {}, operator:)
    get "/exports/#{unfinished.id}/download"
    expect(response).to redirect_to("/exports")
    export.chunks.delete_all
    get "/exports/#{export.id}/download"
    expect(response).to redirect_to("/exports")
    export.update_columns(expires_at: 1.second.ago)
    get "/exports/#{export.id}/download"
    expect(response).to have_http_status(:not_found)
    get "/exports"
    expect(listed.size).to eq(1)
  end

  it "says when 3 are at work, and refuses a kind or format it does not have" do
    3.times { post "/exports", params: { kind: "hosts", file_format: "csv" } }
    post "/exports", params: { kind: "hosts", file_format: "csv" }
    follow_redirect!
    expect(response.body).to include("3 exports are still being made")
    [ { kind: "operators", file_format: "csv" }, { kind: "hosts", file_format: "xlsx" }, { kind: { a: 1 }, file_format: "csv" } ].each do |params|
      post "/exports", params: params
      expect(response).to have_http_status(:unprocessable_content), params.inspect
    end
    expect(Export.count).to eq(3)
  end

  it "does not count its own refreshing as the operator's activity" do
    get "/exports"
    session = OperatorSession.last
    session.update_columns(last_seen_at: 10.minutes.ago) if session.has_attribute?(:last_seen_at)
    expect { get "/exports/progress" }.not_to(change { session.reload.attributes })
  end
end
