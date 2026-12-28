require "rails_helper"

# GET /api/operator/v1/cis-exceptions, and the excepted failures in the compliance read (CIS-EXCEPTIONS #550, ADR 0044, FR-6.6).
RSpec.describe "Operator API CIS exceptions", type: :request do
  let(:credential) { ServiceCredentials.create!(name: "Reports", scopes: %w[compliance:read], expiry: "90d", actor: Audit::SYSTEM).plaintext }
  let(:rules) { compliance_rules(2) }
  let(:host) { enrolled_host(name: "vm-01", hostname: "vm-01.example.lan").first.tap { |h| h.edit!({ tags: %w[web] }, actor: Audit::SYSTEM) } }

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  def read(path, as: credential) = get("/api/operator/v1/#{path}", headers: api_headers(as))

  def exception!(rule, **target)
    params = { **target, reason: "This is what the host is for.", expires_on: (Date.current + 30).iso8601 }
    CisExceptions.record!(rule:, actor: Audit::SYSTEM, params:).exception
  end

  def expect_contract(schema)
    expect(response).to have_http_status(:ok), response.body
    expect(OperatorApi::Schema.errors(schema, 1, json)).to eq([]), -> { json.inspect }
  end

  describe "GET /cis-exceptions" do
    it "lists those in force and suspended, with the hosts they cover, and no others" do
      medium, other = rules["medium"]
      cis_results!(host, medium => "fail", other => "fail", rules["low"].first => "pass")
      tagged, own, passing, ended = exception!(medium, tag: "web"), exception!(other, host_id: host.id), exception!(rules["low"].first, tag: "web"), exception!(rules["low"].last, tag: "web")
      CisExceptions.end!(ended, actor: Audit::SYSTEM)
      CisException.create!(cis_rule: rules["high"].first, tag: "web", reason: "Past its last day.", severity: "high", created_at: 10.days.ago, expires_on: Date.current - 1)
      read("cis-exceptions")
      expect_contract("cis-exceptions.response")
      expect(json["exceptions"].map { |e| e.values_at("id", "excepted_hosts") }).to eq([ [ tagged.id, nil ], [ own.id, nil ], [ passing.id, nil ] ]) # not counted yet

      CisExceptions::Recount.drain!
      CisRule.with_write_lock { CisRule.define!(CisRules::Definition.from_h(cis_rule_hash(key: other.key, severity: "critical")), actor: Audit::SYSTEM) }
      CisExceptions::Recount.drain!
      read("cis-exceptions")
      expect_contract("cis-exceptions.response")
      expect(json).to include("next_after" => nil)
      expect(json["exceptions"].map { |e| e.values_at("rule", "host", "tag", "state", "suspended_severity", "excepted_hosts") }).to eq([
        [ medium.key, nil, "web", "in_force", nil, 1 ], [ other.key, { "id" => host.id, "hostname" => "vm-01.example.lan" }, nil, "suspended", "critical", 0 ],
        [ rules["low"].first.key, nil, "web", "in_force", nil, 0 ]
      ])
    end

    it "pages by id in a fixed number of statements" do
      stub_const("OperatorApi::V1::CisExceptionsController::PAGE_SIZE", 2)
      ids = Array.new(5) { |i| exception!(rules["low"].first, tag: "t#{i}").id }
      read("cis-exceptions")
      expect([ json["exceptions"].map { |e| e["id"] }, json["next_after"] ]).to eq([ ids[0, 2], ids[1] ])
      read("cis-exceptions?after=#{ids[1]}")
      expect([ json["exceptions"].map { |e| e["id"] }, json["next_after"] ]).to eq([ ids[2, 2], ids[3] ])
      read("cis-exceptions?after=#{ids[3]}")
      expect([ json["exceptions"].map { |e| e["id"] }, json["next_after"] ]).to eq([ ids[4, 1], nil ])

      statements = lambda do
        list = []
        ActiveSupport::Notifications.subscribed(->(*, payload) { list << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }, "sql.active_record") { read("cis-exceptions") }
        list.size
      end
      few = statements.call
      stub_const("OperatorApi::V1::CisExceptionsController::PAGE_SIZE", 5)
      expect(statements.call).to eq(few)
    end

    it "needs compliance:read, and refuses what it does not take" do
      other = ServiceCredentials.create!(name: "Provisioner", scopes: %w[hosts:read], expiry: "90d", actor: Audit::SYSTEM).plaintext
      read("cis-exceptions", as: other)
      expect(response).to have_http_status(:forbidden)
      read("cis-exceptions?rule=x")
      expect(response).to have_http_status(:unprocessable_content)
      [ "after=x", "after[]=1", "after=-1" ].each do |query|
        read("cis-exceptions?#{query}")
        expect(response).to have_http_status(:bad_request), query
      end
    end
  end

  describe "GET /hosts/:id/compliance" do
    it "counts excepted failures beside the failures, and never raises the score without exceptions" do
      cis_results!(host, rules["medium"][0] => "fail", rules["medium"][1] => "fail", rules["high"][0] => "not_readable", rules["low"][0] => "pass")
      read("hosts/#{host.id}/compliance")
      expect_contract("compliance.response")
      before = json["cis"]
      expect(before).to include("failed" => 2, "excepted" => 0, "excepted_rules" => [], "score" => 0.25, "score_with_exceptions" => 0.25)

      exception!(rules["medium"][0], tag: "web")
      exception!(rules["medium"][0], host_id: host.id) # covers the same failure
      exception!(rules["high"][0], tag: "web") # could not be read: not known, so not excepted
      read("hosts/#{host.id}/compliance") # before any recount: read from the exceptions themselves
      expect_contract("compliance.response")
      expect(json["cis"]).to eq(before.merge("excepted" => 1, "excepted_rules" => [ rules["medium"][0].key ], "score_with_exceptions" => 0.5))
    end

    it "gives a host that is not evaluated no excepted count" do
      exception!(rules["medium"][0], tag: "web")
      read("hosts/#{host.id}/compliance")
      expect_contract("compliance.response")
      expect(json["cis"]).to include("evaluated" => false, "excepted" => nil, "excepted_rules" => nil, "score_with_exceptions" => nil)
    end
  end
end
