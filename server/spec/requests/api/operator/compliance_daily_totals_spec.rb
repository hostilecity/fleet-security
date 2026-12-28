require "rails_helper"

# The fleet's daily compliance totals through the operator API (CIS-TREND #552, ADR 0033, FR-6.7; docs/api/operator/README.md,
# "Daily compliance totals"): the stored days of a range by distribution, the days without totals named and never filled
# in, and no counts, rather than zeros, where no host was evaluated.
RSpec.describe "Operator API daily compliance totals", type: :request do
  let!(:reader) { ServiceCredentials.create!(name: "Reports", scopes: %w[compliance:read], expiry: "90d", actor: Audit::SYSTEM) }

  def daily_totals(params, as: reader.plaintext) = get("/api/operator/v1/compliance/daily-totals", params:, headers: api_headers(as))

  def day!(day, distribution: "debian-13", **values)
    defaults = { taken_at: day.in_time_zone("UTC") + 1.day + 10.minutes, hosts_evaluated: 2, hosts_not_evaluated: 1, passed: 90, failed: 10, not_readable: 3,
                 critical: 1, high: 2, medium: 3, low: 4, excepted_medium: 1, excepted_low: 2, rules_changed: false }
    ComplianceDailyTotal.insert!(defaults.merge(day:, distribution:, **values))
  end

  def expect_contract
    expect(response).to have_http_status(:ok), response.body
    expect(OperatorApi::Schema.errors("compliance-daily-totals.response", 1, json)).to eq([]), -> { json.inspect }
  end

  def expect_refusal(status, code, message)
    expect(response).to have_http_status(status), response.body
    expect(json["error"]).to include("code" => code, "message" => message)
    expect(OperatorApi::Schema.errors("error.response", 1, json)).to eq([])
  end

  it "gives each stored day of the range by distribution, and names the days without totals" do
    day!(Date.new(2026, 11, 30)) # before the range
    day!(Date.new(2026, 12, 1), distribution: "ubuntu-26.04", rules_changed: true)
    day!(Date.new(2026, 12, 1))
    day!(Date.new(2026, 12, 3))
    day!(Date.new(2026, 12, 5)) # after it
    daily_totals({ from: "2026-12-01", to: "2026-12-04" })
    expect_contract
    expect(json.values_at("from", "to", "missing_days")).to eq([ "2026-12-01", "2026-12-04", %w[2026-12-02 2026-12-04] ])
    expect(json["days"].map { |day| [ day["day"], day["taken_at"], day["distributions"].pluck("distribution", "rules_changed") ] }).to eq([
      [ "2026-12-01", "2026-12-02T00:10:00Z", [ [ "debian-13", false ], [ "ubuntu-26.04", true ] ] ], [ "2026-12-03", "2026-12-04T00:10:00Z", [ [ "debian-13", false ] ] ]
    ])
    expect(json.dig("days", 0, "distributions", 0)).to eq(
      "distribution" => "debian-13", "rules_changed" => false, "hosts_evaluated" => 2, "hosts_not_evaluated" => 1, "passed" => 90, "failed" => 10,
      "not_readable" => 3, "failed_by_severity" => { "critical" => 1, "high" => 2, "medium" => 3, "low" => 4 },
      "excepted" => 3, "excepted_by_severity" => { "critical" => 0, "high" => 0, "medium" => 1, "low" => 2 }
    )
  end

  it "answers with what the job wrote, with null counts where no host was evaluated" do
    travel_to(Time.utc(2026, 12, 2, 0, 10)) do
      host = enrolled_host.first
      record_inventory(host) # Debian 13
      cis_results!(host, compliance_rules(1).values.flatten.first => "fail")
      enrolled_host # nothing reported
      ComplianceDailyTotals.build!
      daily_totals({ from: "2026-12-01", to: "2026-12-01" })
    end
    expect_contract
    by_name = json.dig("days", 0, "distributions").index_by { |row| row["distribution"] }
    expect(by_name.keys).to match_array(FleetDistributions.values.keys)
    expect(by_name["debian-13"]).to include("hosts_evaluated" => 1, "failed" => 1, "failed_by_severity" => { "critical" => 1, "high" => 0, "medium" => 0, "low" => 0 })
    expect(by_name["not_reported"]).to include("hosts_evaluated" => 0, "hosts_not_evaluated" => 1, "passed" => nil, "failed" => nil, "not_readable" => nil, "failed_by_severity" => nil, "excepted" => nil, "excepted_by_severity" => nil)
  end

  it "answers a range with nothing stored with every day missing, up to 366 days, in one statement for the totals" do
    statements = []
    callback = ->(*, payload) { statements << payload[:sql] if payload[:sql].include?("compliance_daily_totals") && payload[:name] != "SCHEMA" }
    ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { daily_totals({ from: "2024-01-01", to: "2024-12-31" }) } # a leap year
    expect_contract
    expect([ json["days"], json["missing_days"].size, statements.size ]).to eq([ [], 366, 1 ])
  end

  it "refuses a missing, unknown, malformed, or impossible range, before any read of the totals" do
    expect(ComplianceDailyTotal).not_to receive(:where)
    daily_totals({ from: "2026-12-01" })
    expect_refusal(:unprocessable_content, "invalid_request", "The to query parameter is required: a UTC day such as 2026-12-01.")
    daily_totals({ from: "2026-12-01", to: "2026-12-02", distribution: "debian-13" })
    expect_refusal(:unprocessable_content, "invalid_request", "Unknown query parameter: distribution.")
    [ "yesterday", "2026-12-01T00:00:00Z", "20261201", "2026-12-01\n", "2026-W49-1", [ "2026-12-01" ], { a: "2026-12-01" } ].each do |value|
      daily_totals({ from: value, to: "2026-12-02" })
      expect_refusal(:bad_request, "validation_failed", "from must be a UTC day such as 2026-12-01.")
    end
    daily_totals({ from: "2026-02-28", to: "2026-02-30" })
    expect_refusal(:bad_request, "validation_failed", "to is not a day of the calendar.")
    daily_totals({ from: "2026-12-02", to: "2026-12-01" })
    expect_refusal(:bad_request, "validation_failed", "from must not be after to.")
    daily_totals({ from: "2025-12-01", to: "2026-12-02" })
    expect_refusal(:bad_request, "validation_failed", "The range must be at most 366 days. Ask for the rest in another request.")
  end

  it "needs compliance:read, which no other scope implies, checked before the range" do
    other = ServiceCredentials.create!(name: "Other", scopes: ServiceCredential::SCOPES - %w[compliance:read], expiry: "90d", actor: Audit::SYSTEM)
    daily_totals({ from: "nonsense" }, as: other.plaintext)
    expect(response).to have_http_status(:forbidden)
    expect(json.dig("error", "code")).to eq("scope_required")
    daily_totals({ from: "2026-12-01", to: "2026-12-02" }, as: "svc_unknown.#{'x' * 43}")
    expect(response).to have_http_status(:unauthorized)
  end

  it "is a read: it writes no audit entry" do
    expect { daily_totals({ from: "2026-12-01", to: "2026-12-02" }) }.not_to change(AuditEntry, :count)
    expect_contract
  end
end
