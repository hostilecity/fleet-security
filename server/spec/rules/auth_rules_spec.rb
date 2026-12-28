require "rails_helper"

# The lockout, password history, sudo and SSH access rules of both starter files (CIS-AUTH, FR-6.9). A rule passes only on what an
# agent found to be in effect: a module that is named and does not do its work fails with another value than one that is missing.
RSpec.describe "PAM, sudo and SSH access rules (CIS-AUTH)" do
  area = /\A(pam\.|sudo\.|sshd\.access_lists\z)/
  # Every word the agent's readers have for these facts.
  words = %w[pam sudo].to_h do |name|
    [ name, Rails.root.join("../agent/src/facts/#{name}.rs").read.scan(/^const [A-Z_]+: &str = "([a-z_]+)";/).flatten ]
  end

  # What the agent's readers give for the files the VM test captured from each stock cloud image; its facts/ubuntu_tests.rs writes and
  # checks both files.
  {
    "debian-13" => [ { "id" => "debian", "version_id" => "13" }, "debian-13-stock-auth-facts.json" ],
    "ubuntu-26.04" => [ { "id" => "ubuntu", "version_id" => "26.04" }, "ubuntu-26.04-stock-facts.json" ]
  }.each do |name, (os, stock)|
    describe name do
      path = Rails.root.join("config/rules/#{name}.yml")
      rules = CisRules::RuleFile.parse(path.read).rules.map(&:definition).select { |rule| rule.fact.match?(area) }

      define_method(:outcome) { |rule, fact| CisRules::Evaluator.call(rule, { rule.fact => fact }, os) }
      define_method(:rule_for) { |fact| rules.find { |rule| rule.fact == fact } }
      define_method(:passing) { |fact, values| values.select { |value| outcome(rule_for(fact), ok_fact(value)).result == "pass" } }

      it "has one rule for each of these facts of the manifest" do
        expect(rules.map(&:fact)).to match_array(ConfigManifest.current.facts.map(&:key).grep(area))
        expect(rules.size).to eq(18)
      end

      it "is not readable, never a pass, without the fact: an agent from before it, or one that could not read it" do
        rules.each do |rule|
          unsupported = { "state" => "unsupported", "value" => nil, "reason" => "this agent version has no reader for this fact" }
          unreadable = { "state" => "unreadable", "value" => nil, "reason" => "permission denied reading /etc/sudoers" }
          expect([ nil, unsupported, unreadable ].map { |fact| outcome(rule, fact).result }.uniq).to eq([ "not_readable" ]), rule.key
        end
      end

      it "passes only the words that mean the setting is in effect" do
        expect(words["pam"]).to include("enforced", "not_enforced", "not_used", "exempt", "never", "set", "not_set")
        expect(words["sudo"]).to include("exceptions", "off", "ignored", "default", "never", "set", "not_set")
        passed = rules.select { |rule| rule.fact.match?(/\Apam\./) }.to_h { |rule| [ rule.fact.delete_prefix("pam."), passing(rule.fact, words["pam"]) ] }
        expect(passed).to eq(
          "faillock.state" => %w[enforced], "faillock.deny" => [], "faillock.unlock_time" => %w[never], "faillock.root_unlock_time" => %w[never],
          "pwhistory.state" => %w[enforced], "pwhistory.remember" => [], "pwhistory.enforce_for_root" => %w[set], "pwhistory.use_authtok" => %w[set],
          "unix.nullok" => %w[not_used not_set], "unix.hash" => [], "unix.remember" => %w[not_used not_set], "unix.use_authtok" => %w[set]
        )
        expect(%w[use_pty logfile timestamp_timeout].map { |fact| passing("sudo.#{fact}", words["sudo"]) }).to eq([ %w[set], %w[set], %w[default] ])
      end

      # The facts are text, so each rule compares with a pattern: checked against the numbers it stands for.
      it "compares numbers as the title says" do
        numbers = (0..2000).map(&:to_s)
        expect(passing("pam.faillock.deny", numbers)).to eq(("1".."5").to_a)
        expect(passing("pam.faillock.unlock_time", numbers)).to eq(("900".."2000").to_a)
        expect(passing("pam.faillock.root_unlock_time", numbers)).to eq(("60".."2000").to_a)
        expect(passing("pam.pwhistory.remember", numbers)).to eq(("24".."2000").to_a)
        minutes = numbers + %w[0.5 9.99 14.999 15.0001 15.5 99.5]
        expect(passing("sudo.timestamp_timeout", minutes)).to eq(("0".."15").to_a + %w[0.5 9.99 14.999])
        expect([ passing("sudo.nopasswd_rules", (0..20).to_a), passing("sudo.no_authenticate_lines", (0..20).to_a) ]).to eq([ [ 0 ], [ 0 ] ])
      end

      it "passes 5 of the 18 on a stock image, and can read every fact" do
        facts = JSON.parse(Rails.root.join("spec/fixtures/cis_rules", stock).read)
        results = rules.to_h { |rule| [ rule.key.delete_prefix("ubuntu-2604-"), CisRules::Evaluator.call(rule, facts, os).result ] }
        expect(results.select { |_, result| result == "pass" }.keys)
          .to match_array(%w[pam-unix-hashing pam-unix-no-remember sudo-use-pty sudo-timeout sudo-no-unauthenticated-defaults])
        expect(results.values.tally).to eq("pass" => 5, "fail" => 13)
      end

      # The review of #599 and #603: a title claims only what its fact shows. These name the setting and where it was read.
      it "names the setting, and the stack or file it is read from, in every title" do
        rules.each do |rule|
          _, group, option = rule.fact.match(/\A(pam\.\w+|\w+)\.(\w+)\z/).to_a
          expected = {
            "pam.faillock" => { "state" => "common-auth", "root_unlock_time" => "even_deny_root" }.fetch(option, "pam_faillock's #{option}"),
            "pam.pwhistory" => { "state" => "common-password" }.fetch(option, "pam_pwhistory's #{option}"),
            "pam.unix" => option == "nullok" ? "common-auth and common-password" : "in common-password",
            "sudo" => "sudoers", "sshd" => "AllowUsers, AllowGroups, DenyUsers and DenyGroups"
          }.fetch(group)
          expect(rule.title).to include(expected), "#{rule.key}: #{rule.title}"
          expect(rule.title).to end_with("(a service can differ)") if option == "state"
        end
      end

      it "says that sudo-rs cannot pass the log file rule on Ubuntu only" do
        expect(rule_for("sudo.logfile").remediation.include?("sudo-rs")).to be(name == "ubuntu-26.04")
      end

      it "adds these rules on import and leaves the others as they were" do
        before = YAML.safe_load(path.read).tap { |file| file["rules"].reject! { |rule| rule["fact"].match?(area) } }
        expect(CisRules::Import.call(before.to_json, actor: Audit::SYSTEM)).to be_ok
        EvaluationRun.delete_all
        result = CisRules::Import.call(path.read, actor: Audit::SYSTEM)
        expect(result).to have_attributes(ok?: true, created: match_array(rules.map(&:key)), versioned: [], enabled: [], disabled: [])
        expect(EvaluationRun.sole.scope["rule_ids"]).to match_array(CisRule.where(key: rules.map(&:key)).ids)
      end
    end
  end
end
