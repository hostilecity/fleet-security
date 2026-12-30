require "rails_helper"

# Every page has a header (UX-SHELL, FR-6.1; review of #600, S3): a level-one heading, and a trail back to its navigation entry
# unless it is the entry's own page. Read from the templates, so a page that a spec never renders is checked too.
RSpec.describe "Page headers" do
  # Rendered at the top of a page, and holding the heading or the trail themselves.
  header = "hosts/header"
  tabs = "settings/tabs"
  # Pages with no trail, and why.
  without_trail = {
    "overview/show" => "an entry", "first_runs/show" => "in the overview's place", "hosts/index" => "an entry", "risk/show" => "an entry", "cves/index" => "an entry", "compliance/index" => "an entry", "cis_exceptions/index" => "an entry", "rules/index" => "an entry", "tasks/index" => "an entry",
    "agent_releases/index" => "an entry", "data_sources/show" => "an entry", "load_tests/show" => "an entry", "audit_entries/index" => "an entry",
    "alert_rules/index" => "an entry", "alert_destinations/index" => "a view of an entry", "alert_deliveries/index" => "a view of an entry",
    "sessions/new" => "signed out", "pages/privacy" => "also signed out",
    "replica_reads/unavailable" => "stands in for any page", "second_factors/refused" => "stands in for any page"
  }.freeze

  # Not pages of the dashboard: what a page loads into itself, and the simulated fleet's, which have its own bar on top.
  parts = %w[host_vulnerabilities/advisories host_vulnerabilities/rules].freeze

  templates = Rails.root.glob("app/views/**/[!_]*.html.erb").to_h { |path| [ path.relative_path_from(Rails.root.join("app/views")).to_s.delete_suffix(".html.erb"), path.read ] }
                   .reject { |name, _| name.start_with?("layouts/", "load_test/fleet/") || parts.include?(name) }

  it "finds the pages" do
    expect(templates.size).to be > 60
    expect(without_trail.keys - templates.keys).to eq([])
  end

  templates.each do |name, source|
    it "gives #{name} a level-one heading before any other#{", and a trail" unless without_trail.key?(name)}" do
      headings = source.gsub(/<%#.*?%>/m, "").scan(/<h([1-6])\b|render "(#{header})"/).map { |level, partial| partial ? 1 : level.to_i }
      expect(headings.first).to eq(1)
      expect(source).to match(/crumbs\(|render "(#{header}|#{tabs})"/) unless without_trail.key?(name)
    end
  end
end
