require "rails_helper"

# What the CVE search reads in a text (CVE-SEARCH #554).
RSpec.describe CveText do
  def read(text) = described_class.new(text).then { |read| [ read.ids, read.others ] }

  it "finds every id once, whatever is around it, and names what else its word says" do
    { "cve-2099-0001\n(CVE-2099-0001), CVE\u20112099\u20110002" => [ %w[CVE-2099-0001 CVE-2099-0002], [] ],
      "CVE-2099-0001/CVE-2099-0002|CVE-2099-0003:DSA-1-1" => [ %w[CVE-2099-0001 CVE-2099-0002 CVE-2099-0003], %w[DSA-1-1] ],
      "https://example.org/a/CVE-2099-0001?b=1 example.org/CVE-2099-0002" => [ %w[CVE-2099-0001 CVE-2099-0002], [] ],
      "./CVE-2099-0001/a" => [ %w[CVE-2099-0001], %w[a] ],
      "openssl/CVE-2099-0001" => [ %w[CVE-2099-0001], %w[openssl] ],
      "DEBIAN-CVE-2099-0001 ubuntu-cve-2099-0002 RED-CVE-2099-0003" => [ %w[CVE-2099-0001 CVE-2099-0002 CVE-2099-0003], %w[RED] ],
      "CVE-2099-0001-openssl CVE-2099-0002-CVE-2099-0003" => [ %w[CVE-2099-0001 CVE-2099-0002 CVE-2099-0003], %w[openssl] ],
      "[CVE-2099-0001] -- \u00abnginx\u00bb example.org/a" => [ %w[CVE-2099-0001], %w[nginx example.org/a] ],
      "\xFFCVE-2099-0001\xFF" => [ %w[CVE-2099-0001], [] ], "" => [ [], [] ] }.each { |text, found| expect(read(text)).to eq(found), text.inspect }
  end

  it "takes nothing for an id that is not one" do
    text = "XCVE-2099-0001 CVE-2099-0001-2 CVE-2099-001 CVE-99-0001 CVE-2099 CVE-2099-0001x \u00e9CVE-2099-0001 CVE-2099-#{'1' * 20} CVE--2099-0001"
    expect(read(text)).to eq([ [], text.split ])
  end

  # Review of #620, N7: text made to be slow, at the most a page takes. Rails stops an expression after a second.
  it "reads any text of the longest size without a wait" do
    [ "a", "-", "(", ".", "a.", "CVE-", "CVE-2099-", "CVE-2099-0001", "CVE-2099-0001-", "CVE-2099-0001-1", "(CVE-2099-0001)", "\u00e9", "a(", "\u2011", "CVE-2099-0001/", "a|" ].each do |piece|
      text = "#{(piece * described_class::MAX).byteslice(0, described_class::MAX - 1).scrub('')}!"
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      read(text)
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 3, piece
    end
  end
end
