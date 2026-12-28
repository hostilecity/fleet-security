require "rails_helper"

# What a stored entry says (KEV-DETAILS #557).
RSpec.describe KevEntry do
  it "gives ransomware use as true or not known, never as no" do
    expect([ true, false ].map { |known| described_class.new(known_ransomware: known).ransomware }).to eq([ true, nil ])
  end

  it "finds the advisories of a CVE due before a day, by any form of its id, and none for an entry with no date" do
    { "CVE-2099-0001" => "2026-12-01", "CVE-2099-0002" => "2026-12-02", "CVE-2099-0003" => nil }.each { |cve_id, due_date| described_class.create!(cve_id:, due_date:, date_added: "2026-11-10") }
    ids = { "DEBIAN-CVE-2099-0001" => [], "USN-1-1" => %w[UBUNTU-CVE-2099-0001 UBUNTU-CVE-2099-0002], "DSA-1-1" => %w[CVE-2099-0002], "DEBIAN-CVE-2099-0003" => [] }
          .to_h { |advisory_id, aliases| [ advisory_id, Advisory.create!(advisory_id:, source: "test", aliases:, severity: "high", modified_at: Time.current).id ] }
    expect(described_class.advisory_ids_due_before(Date.new(2026, 12, 2))).to match_array(ids.values_at("DEBIAN-CVE-2099-0001", "USN-1-1"))
    expect(described_class.advisory_ids_due_before(Date.new(2026, 12, 1))).to eq([])
  end
end
