require "rails_helper"

# The kernel rules of debian-13.yml over what a real, stock Debian 13 cloud image reports (CIS-KERNEL): the facts the agent's
# readers give for the fixtures the VM test captured (agent/tests/fixtures/facts/debian13/kernel/). The agent's
# facts/ubuntu_tests.rs writes and checks the file. The other Debian facts have no capture of a real host.
RSpec.describe "Debian 13 kernel rules on a stock cloud image" do
  facts = JSON.parse(Rails.root.join("spec/fixtures/cis_rules/debian-13-stock-kernel-facts.json").read)
  definitions = CisRules::RuleFile.parse(Rails.root.join("config/rules/debian-13.yml").read).rules.map(&:definition).select { |rule| facts.key?(rule.fact) }
  results = definitions.to_h { |rule| [ rule.key, CisRules::Evaluator.call(rule, facts, { "id" => "debian", "version_id" => "13" }).result ] }

  it "fails exactly the rules a stock image does not meet, and can read every fact" do
    expect(results.select { |_, result| result == "fail" }.keys).to match_array(<<~KEYS.split)
      ptrace-restricted kernel-pointers-hidden
      send-redirects-off-all-interfaces send-redirects-off-new-interfaces redirects-refused-all-interfaces redirects-refused-new-interfaces
      gateway-redirects-refused-all-interfaces gateway-redirects-refused-new-interfaces source-check-strict-all-interfaces
      source-check-strict-new-interfaces martians-logged-all-interfaces martians-logged-new-interfaces
      ipv6-redirects-refused-all-interfaces ipv6-redirects-refused-new-interfaces ipv6-router-advertisements-ignored-all-interfaces
      ipv6-router-advertisements-ignored-new-interfaces
      dccp-off overlay-off rds-off sctp-off squashfs-off tipc-off udf-off
    KEYS
    expect(results.values.tally).to eq("fail" => 23, "pass" => 23)
  end

  # The cloud kernel is built without them, so nothing has to be blocked. Debian's other kernels were not measured.
  it "passes the drivers the cloud kernel was built without" do
    off = %w[cramfs freevxfs hfs hfsplus jffs2 usb_storage]
    expect(facts.values_at(*off.map { |name| "kernel_module.#{name}" }).map { |fact| fact["value"] }.uniq).to eq([ "not_in_kernel" ])
  end
end
