require "rails_helper"

# The sudo rules of both starter files (CIS-AUTH, FR-6.9, ADR 0046), over the words and counts that the agent gives for the sudoers files.
RSpec.describe "sudo rules (CIS-AUTH)" do
  sudo = /\Asudo\./
  words = Rails.root.join("../agent/src/facts/sudo.rs").read.scan(/^const [A-Z_]+: &str = "([a-z_]+)";/).flatten

  # What the agent's reader gives for the files the VM test captured from each stock cloud image; its facts/ubuntu_tests.rs writes and
  # checks both files.
  {
    "debian-13" => [ { "id" => "debian", "version_id" => "13" }, "debian-13-stock-sudo-facts.json" ],
    "ubuntu-26.04" => [ { "id" => "ubuntu", "version_id" => "26.04" }, "ubuntu-26.04-stock-facts.json" ]
  }.each do |name, (os, stock)|
    describe name do
      path = Rails.root.join("config/rules/#{name}.yml")
      rules = CisRules::RuleFile.parse(path.read).rules.map(&:definition).select { |rule| rule.fact.match?(sudo) }

      define_method(:outcome) { |rule, fact| CisRules::Evaluator.call(rule, { rule.fact => fact }, os) }
      define_method(:rule_for) { |fact| rules.find { |rule| rule.fact == "sudo.#{fact}" } }
      define_method(:passing) { |fact, values| values.select { |value| outcome(rule_for(fact), ok_fact(value)).result == "pass" } }

      it "has one rule for each sudo fact of the manifest, and names sudoers in each title" do
        expect(rules.map(&:fact)).to match_array(ConfigManifest.current.facts.map(&:key).grep(sudo))
        expect(rules.map(&:title)).to all(include("sudoers"))
        expect(rules.size).to eq(5)
      end

      it "is not readable, never a pass, without the fact" do
        rules.each do |rule|
          unreadable = { "state" => "unreadable", "value" => nil, "reason" => "permission denied reading /etc/sudoers" }
          expect([ nil, unreadable ].map { |fact| outcome(rule, fact).result }.uniq).to eq([ "not_readable" ]), rule.key
        end
      end

      it "passes only a setting that is in effect for everybody, and only without an exception to the password" do
        expect(words).to include("exceptions", "off", "ignored", "default", "never", "set", "not_set")
        expect(%w[use_pty logfile timestamp_timeout].map { |fact| passing(fact, words) }).to eq([ %w[set], %w[set], %w[default] ])
        minutes = (0..2000).map(&:to_s) + %w[0.5 9.99 14.999 15.0001 15.5 99.5]
        expect(passing("timestamp_timeout", minutes)).to eq(("0".."15").to_a + %w[0.5 9.99 14.999])
        expect(%w[nopasswd_rules no_authenticate_lines].map { |fact| passing(fact, (0..20).to_a) }).to eq([ [ 0 ], [ 0 ] ])
      end

      it "passes 3 of the 5 on a stock image, where cloud-init lets the first user skip the password" do
        facts = JSON.parse(Rails.root.join("spec/fixtures/cis_rules", stock).read)
        results = rules.to_h { |rule| [ rule.key.delete_prefix("ubuntu-2604-"), CisRules::Evaluator.call(rule, facts, os).result ] }
        expect(results).to eq("sudo-use-pty" => "pass", "sudo-log-file" => "fail", "sudo-timeout" => "pass", "sudo-no-nopasswd" => "fail",
                              "sudo-no-unauthenticated-defaults" => "pass")
      end

      it "says that sudo-rs cannot pass the log file rule on Ubuntu only" do
        expect(rule_for("logfile").remediation.include?("sudo-rs")).to be(name == "ubuntu-26.04")
      end
    end
  end
end
