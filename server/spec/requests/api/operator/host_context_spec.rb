require "rails_helper"

# A host's owner, environment, criticality and internet exposure through the operator API (ASSET-CONTEXT #558, FR-6.8, ADR
# 0033): set at pre-registration, changed on the credential's own hosts, read with every host, and filtered by.
RSpec.describe "Operator API host context", type: :request do
  let!(:console) { issue("VM console", ServiceCredential::SCOPES) }
  let(:credential) { console.plaintext }
  let(:context) { { "owner" => "Platform Team", "environment" => "production", "criticality" => "critical", "internet_exposed" => true } }
  let(:unset) { context.transform_values { nil } }

  def issue(name, scopes) = ServiceCredentials.create!(name:, scopes:, expiry: "90d", actor: Audit::SYSTEM)

  def set(host, body, as: credential) = patch("/api/operator/v1/hosts/#{host.is_a?(Host) ? host.id : host}/context", params: body.to_json, headers: api_headers(as))

  def list(params = {}, as: credential) = get("/api/operator/v1/hosts", params: { all: "true", **params }, headers: api_headers(as))

  def own_host(hostname = "vm-01.example.lan", as: console, **attributes)
    Host.register!({ name: hostname, hostname:, **attributes }, actor: as.record, created_by_service_credential: as.record)
  end

  def expect_refused(status, code)
    expect(response).to have_http_status(status), response.body
    expect(json.dig("error", "code")).to eq(code)
    expect(OperatorApi::Schema.errors("error.response", 1, json)).to eq([])
  end

  def expect_host(expected)
    expect(response).to have_http_status(:ok), response.body
    expect(OperatorApi::Schema.errors("host.response", 1, json)).to eq([])
    expect(json["host"]).to include(expected)
  end

  def edits(host) = AuditEntry.for_target(host).where(action: Audit::Actions::HOST_EDITED).chronological.to_a

  describe "POST /hosts" do
    def preregister(body) = post_api("/api/operator/v1/hosts", { "name" => "vm-01", "hostname" => "vm-01.example.lan", **body }, credential)

    it "takes the four, needs only hosts:preregister, and audits them with the credential as actor" do
      post_api("/api/operator/v1/hosts", { "name" => "vm-01", "hostname" => "vm-01.example.lan", **context }, issue("Adder", %w[hosts:preregister]).plaintext)
      expect(response).to have_http_status(:created)
      expect(OperatorApi::Schema.errors("host-token.response", 1, json)).to eq([])
      expect(json["host"]).to include(context)
      expect(AuditEntry.where(action: Audit::Actions::HOST_CREATED).sole.changeset).to include(context.transform_values { |value| [ nil, value ] })
    end

    it "lets hosts:preregister set them only once, at creation" do
      adder = issue("Adder", %w[hosts:preregister])
      host = own_host(as: adder, criticality: "high")
      post_api("/api/operator/v1/hosts", { "name" => "vm-01", "hostname" => host.hostname, "criticality" => "low" }, adder.plaintext)
      expect_refused(:conflict, "host_exists")
      set(host, { "criticality" => "low" }, as: adder.plaintext)
      expect_refused(:forbidden, "scope_required")
      expect(host.reload.criticality).to eq("high")
    end

    it "gives null for each that is left out or sent as null" do
      preregister("owner" => nil)
      expect(response).to have_http_status(:created)
      expect(json["host"]).to include(unset)
    end

    it "refuses a bad value naming the field, not the value, and creates nothing" do
      preregister("environment" => "prod/eu", "owner" => "Not set")
      expect_refused(:bad_request, "validation_failed")
      expect(json.dig("error", "details").pluck("pointer")).to contain_exactly("/environment", "/owner")
      expect(response.body).not_to include("prod/eu")
      expect(Host.count).to eq(0)
    end
  end

  describe "PATCH /hosts/:id/context" do
    it "sets the fields sent, leaves the others, clears with null, and audits each change with the credential as actor" do
      host = own_host
      set(host, context)
      expect_host(context.merge("id" => host.id, "managed" => true, "distribution" => nil))
      set(host, { "environment" => " Lab ", "internet_exposed" => nil })
      expect_host(context.merge("environment" => "lab", "internet_exposed" => nil))
      expect(edits(host).map(&:changeset)).to eq([ context.transform_values { |value| [ nil, value ] }, { "environment" => %w[production lab], "internet_exposed" => [ true, nil ] } ])
      expect(edits(host).map { |entry| [ entry.actor_type, entry.actor_id ] }.uniq).to eq([ [ "service_credential", console.record.id ] ])
      expect { set(host, { "criticality" => "critical" }) }.not_to change(AuditEntry, :count)
      expect_host("criticality" => "critical")
    end

    it "keeps the host's distribution in the answer" do
      host = own_host
      token = Enrollment::IssueToken.call(host:, actor: Audit::SYSTEM)
      post_api("/api/v1/enroll", { schema_version: 1, agent_version: "0.1.0", token:, hostname: host.hostname, machine_id: nil })
      record_inventory(host.reload)
      get "/api/operator/v1/hosts/#{host.id}", headers: api_headers(credential)
      distribution = json.dig("host", "distribution")
      expect(distribution).to be_present
      set(host, context)
      expect_host(context.merge("distribution" => distribution, "enrollment_state" => "active"))
    end

    it "answers a dashboard host, another lineage's host and an unknown id alike, changing nothing" do
      theirs = own_host("vm-02.example.lan", as: issue("Other", ServiceCredential::SCOPES))
      dashboard = create(:host)
      answers = [ theirs, dashboard, 999_999_999 ].map do |host|
        expect { set(host, context) }.not_to change(AuditEntry, :count)
        expect_refused(:not_found, "not_found")
        json["error"].except("request_id")
      end
      expect(answers.uniq.size).to eq(1)
      expect([ theirs, dashboard ].map { |host| host.reload.owner }).to eq([ nil, nil ])
    end

    it "lets a successor set its predecessor's hosts" do
      host = own_host
      successor = ServiceCredentials::Replace.call(console.record, expiry: "90d", actor: Audit::SYSTEM)
      set(host, context)
      expect_refused(:unauthorized, "unauthorized")
      set(host, context, as: successor.plaintext)
      expect_host(context)
    end

    it "needs hosts:context, which no other scope implies and which implies no other" do
      host = own_host
      set(host, context, as: issue("All but one", ServiceCredential::SCOPES - %w[hosts:context]).plaintext)
      expect_refused(:forbidden, "scope_required")
      only = issue("Context", %w[hosts:context]).plaintext
      list({}, as: only)
      expect_refused(:forbidden, "scope_required")
      set(999_999_999, context, as: only)
      expect_refused(:not_found, "not_found")
    end

    it "sets a host whose description breaks a rule of the model, instead of a 500 (review of #636)" do
      host = own_host
      Host.where(id: host.id).update_all(description: "a\u0007b")
      set(host, context)
      expect_host(context)
    end

    it "refuses a retired host with 409, changing nothing" do
      host = own_host
      host.retire!(actor: Audit::SYSTEM)
      set(host, context)
      expect_refused(:conflict, "host_retired")
      expect(host.reload.owner).to be_nil
    end

    it "refuses another field, and a value no host may have" do
      host = own_host
      set(host, context.merge("tags" => %w[web]))
      expect_refused(:unprocessable_content, "invalid_request")
      [ { "environment" => "prod/eu" }, { "environment" => "not_set" }, { "owner" => "Not set" }, { "owner" => "a\u0007" }, { "owner" => "\u200b" }, { "internet_exposed" => 1 } ].each do |body|
        set(host, body)
        expect_refused(:bad_request, "validation_failed")
      end
      expect(host.reload).to have_attributes(unset)
    end

    root = Rails.root.join("../docs/api/operator/examples/v1/host-context.request")
    root.glob("*/*.json").each do |path|
      valid = path.dirname.basename.to_s == "valid"
      it "#{valid ? 'accepts' : 'refuses'} the example #{path.basename}" do
        set(own_host, JSON.parse(path.read))
        valid ? expect_host({}) : expect_refused(:bad_request, "validation_failed")
      end
    end
  end

  describe "GET /hosts?all=true, filtered" do
    let!(:gateway) { own_host("vm-01.example.lan", **context) }
    let!(:lab) { own_host("vm-02.example.lan", owner: "Web", environment: "lab", criticality: "low", internet_exposed: false) }
    let!(:nothing_set) { own_host("vm-03.example.lan") }

    def ids(params)
      list(params)
      expect(response).to have_http_status(:ok), response.body
      expect(OperatorApi::Schema.errors("hosts.response", 1, json)).to eq([])
      json["hosts"].pluck("id")
    end

    it "gives the hosts with each value, all of the values when several, and not_set apart from low and false" do
      expect(ids({})).to eq([ gateway.id, lab.id, nothing_set.id ])
      expect(json["hosts"].last).to include(unset)
      lab.set_context!({ owner: "Am\u00e9lie" }, actor: Audit::SYSTEM)
      expect(ids(owner: "Ame\u0301lie")).to eq([ lab.id ])
      expect(ids(owner: "platform  TEAM")).to eq([ gateway.id ])
      expect(ids(environment: "Lab")).to eq([ lab.id ])
      expect(ids(criticality: "low")).to eq([ lab.id ])
      expect(ids(internet_exposed: "false")).to eq([ lab.id ])
      expect(ids(internet_exposed: "true", criticality: "critical")).to eq([ gateway.id ])
      expect(ids(internet_exposed: "true", criticality: "low")).to eq([])
      AssetContext::ATTRIBUTES.each { |name| expect(ids(name => "not_set")).to eq([ nothing_set.id ]), name }
    end

    it "pages by id, and leaves retired hosts out unless asked" do
      more = Array.new(2) { |i| own_host("vm-1#{i}.example.lan", criticality: "low") }
      more.last.retire!(actor: Audit::SYSTEM)
      expect(ids(criticality: "low", limit: 1)).to eq([ lab.id ])
      expect(json["next_after"]).to eq(lab.id)
      expect(ids(criticality: "low", limit: 1, after: lab.id)).to eq([ more.first.id ])
      expect(json["next_after"]).to be_nil
      expect(ids(criticality: "low", include_retired: "true")).to eq([ lab.id, *more.map(&:id) ])
    end

    it "refuses a value no host could have, and a filter without all=true" do
      [ { criticality: "urgent" }, { criticality: "" }, { internet_exposed: "yes" }, { environment: "prod/eu" }, { environment: " " }, { owner: "" }, { owner: "a\u0000b" }, { owner: "a" * 101 } ].each do |params|
        list(params)
        expect_refused(:bad_request, "validation_failed")
      end
      get "/api/operator/v1/hosts", params: { hostname: "vm-01.example.lan", criticality: "low" }, headers: api_headers(credential)
      expect_refused(:unprocessable_content, "invalid_request")
    end
  end
end
