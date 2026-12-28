# Helpers for the operator API's reads (API-FINDINGS #553, ADR 0041).
module OperatorReads
  def self.included(base)
    base.let!(:reader) { ServiceCredentials.create!(name: "SIEM", scopes: %w[hosts:read compliance:read findings:read packages:read], expiry: "90d", actor: Audit::SYSTEM) }
    base.let(:credential) { reader.plaintext }
  end

  def read(path, params = {}, as: credential) = get("/api/operator/v1#{path}", params:, headers: api_headers(as))

  # Reads path, checks the answer against its schema, and returns it.
  def read!(path, schema, params = {})
    read(path, params)
    expect(response).to have_http_status(:ok), response.body
    expect(OperatorApi::Schema.errors(schema, 1, json)).to eq([]), -> { json.inspect }
    json
  end

  def expect_refusal(status, code)
    expect(response).to have_http_status(status), response.body
    expect(json.dig("error", "code")).to eq(code)
    expect(OperatorApi::Schema.errors("error.response", 1, json)).to eq([])
  end

  # Every page of a list from its first request on: [the answers].
  def pages(path, schema, params = {})
    answers = [ read!(path, schema, params) ]
    answers << read!(path, schema, params.merge(cursor: answers.last["next_cursor"])) while answers.last["next_cursor"]
    answers
  end

  def statements
    list = []
    callback = ->(*, payload) { list << payload[:sql] unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }
    ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { yield }
    list
  end
end
