# The operator API's OpenAPI document, docs/api/operator/openapi.json (OPS-METRICS #580, ADR 0045, FR-6.14), against the
# routes, the controllers, the schemas and what each endpoint takes.
require "rails_helper"

RSpec.describe OperatorApi::OpenApi do
  let(:document) { JSON.parse(described_class.file.read) }
  let(:operations) { document["paths"].flat_map { |path, verbs| verbs.map { |verb, operation| [ "#{verb.upcase} #{path}", operation ] } }.to_h }

  # What to add for each endpoint with no entry in OpenApi.operations. The document cannot be built without them.
  def missing_entries
    described_class.endpoints.reject { |endpoint| described_class.operations.key?(endpoint.action) }.map do |endpoint|
      <<~TEXT
        #{endpoint.verb.upcase} #{endpoint.path} is not in the OpenAPI document. In server/lib/operator_api/open_api.rb, add to the hash in `operations`:

          "#{endpoint.action}" => Operation.new(id: "<camelCase name, used once>", summary: "<what it does>", response: "<schema in docs/api/operator/schemas/v1, without .schema.json>",
            query: { "<parameter>" => [ "<description>", <JSON schema> ] }, errors: %w[<statuses besides #{described_class::COMMON_ERRORS.join(', ')}>]),

        with status: if it does not answer 200, required: for parameters that must be sent, and no query: if it takes none. The scope#{' and the body' if endpoint.body} are read from the controller.
        Then, in server/, run bin/rails operator_api:openapi and commit docs/api/operator/openapi.json.
      TEXT
    end
  end

  it "has an entry for every endpoint" do
    expect(missing_entries).to be_empty, missing_entries.join("\n")
  end

  it "says what to add for an endpoint without one" do
    allow(described_class).to receive(:operations).and_return(described_class.operations.except("cves#show"))
    expect(missing_entries.sole).to include("GET /cves/{id} is not in", "server/lib/operator_api/open_api.rb", '"cves#show" => Operation.new(', "bin/rails operator_api:openapi")
  end

  it "is what the routes, controllers and schemas give now" do
    expect(described_class.file).to eq(Rails.root.join("../docs/api/operator/openapi.json").expand_path)
    expect(described_class.file.read == described_class.text).to be(true), "docs/api/operator/openapi.json is out of date: run bin/rails operator_api:openapi and commit it"
  end

  it "is a valid OpenAPI 3.1 document, with every reference resolved and each operation named once" do
    expect(document["openapi"]).to start_with("3.1.")
    expect(JSONSchemer.openapi(document).validate.map { |error| error.slice("data_pointer", "error") }).to eq([])
    references = document.to_json.scan(/"\$ref":"([^"]+)"/).flatten.uniq
    expect(references).to all(satisfy { |reference| document.dig(*reference.delete_prefix("#/").split("/")) })
    ids = operations.values.pluck("operationId")
    expect(ids.uniq).to eq(ids)
  end

  # Counted from Rails' own routes here, not through OpenApi.endpoints.
  it "has every route of the operator API and no other, each with the scope its controller asks for" do
    routes = Rails.application.routes.routes.select { |route| route.path.spec.to_s.start_with?("/api/operator/v1") && route.defaults[:action] != "not_found" }
    scopes = routes.to_h do |route|
      controller = "#{route.defaults[:controller]}_controller".camelize.constantize
      [ "#{route.verb} #{route.path.spec.to_s.delete_prefix('/api/operator/v1').gsub(/:(\w+)/, '{\1}')}", controller.action_scopes.fetch(route.defaults[:action]) ]
    end
    expect(operations.transform_values { |operation| operation["security"].sole["serviceCredential"].sole }).to eq(scopes)
    expect(described_class.operations.keys).to match_array(described_class.endpoints.map(&:action)) # nothing written for a route that is gone
  end

  it "carries every schema of the contract as it is, and uses each" do
    schemas = OperatorApi::Schema.dir.join("v1").glob("*.schema.json").to_h { |path| [ path.basename.to_s.delete_suffix(".schema.json"), JSON.parse(path.read).except("$schema") ] }
    expect(document.dig("components", "schemas")).to eq(schemas)
    used = document.except("components").to_json + document.dig("components", "responses").to_json
    expect(schemas.keys).to all(satisfy { |name| used.include?("\"#/components/schemas/#{name}\"") })
  end

  it "gives an SBOM by its media types, with no schema of this API" do
    content = operations.dig("GET /hosts/{id}/sbom", "responses", "200", "content")
    expect(content.keys).to eq([ Sbom::Cyclonedx::MEDIA_TYPE, Sbom::Spdx::MEDIA_TYPE ])
    expect(content.to_json).not_to include("$ref")
  end

  it "refuses a schema with a reference, which would be read from the wrong place" do
    allow(OperatorApi::Schema).to receive(:unfollowed_keywords).and_return(%w[$ref if])
    expect { described_class.schema("host.response") }.to raise_error(ArgumentError, "host.response.schema.json uses $ref, which the OpenAPI document cannot carry over")
  end

  # Every endpoint refuses a parameter it does not take (422, "Unknown query parameter"), so each one here says which it takes.
  it "names every query parameter an endpoint takes and none it refuses", type: :request do
    credential = ServiceCredentials.create!(name: "Reader", scopes: ServiceCredential::SCOPES, expiry: "90d", actor: Audit::SYSTEM).plaintext
    host! agent_host
    host = create(:host)
    takes = lambda do |path, names|
      OperatorApi.limiters.each(&:clear)
      get "/api/operator/v1#{path.sub('/cves/{id}', '/cves/CVE-2026-1').sub('{id}', host.id.to_s)}", params: names.index_with("true"), headers: api_headers(credential)
      !response.body.include?("Unknown query parameter")
    end
    documented = operations.select { |name, _| name.start_with?("GET ") }.to_h { |name, operation| [ name.delete_prefix("GET "), Array(operation["parameters"]).select { |p| p["in"] == "query" }.pluck("name") ] }
    without, with = documented.partition { |_, names| names.empty? }
    # The two of a host ignore a query string, and /deadlines refuses any.
    expect(without.map(&:first)).to contain_exactly("/hosts/{id}", "/hosts/{id}/compliance", "/deadlines")
    every = documented.values.flatten.uniq
    expect(every.select { |name| takes.("/deadlines", [ name ]) }).to eq([])
    with.each do |path, names|
      # GET /hosts takes hostname without limit, and limit only with all=true.
      base = path == "/hosts" ? %w[all] : []
      taken = every.select { |name| takes.(path, [ *base, name ].uniq) || (base.any? && takes.(path, [ name ])) }
      expect(taken).to match_array(names), path
    end
  end
end
