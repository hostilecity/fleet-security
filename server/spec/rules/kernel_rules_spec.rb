require "rails_helper"

# The kernel setting and module rules of both starter files (CIS-KERNEL, FR-6.9). A rule passes only on what an agent saw: a host
# whose agent does not know the facts is not readable, and only a driver that is blocked or left out of the kernel is off.
RSpec.describe "Kernel setting and module rules (CIS-KERNEL)" do
  kernel = /\A(sysctl|kernel_module)\./
  words = Rails.root.join("../agent/src/facts/kernel_modules.rs").read.scan(/^const [A-Z_]+: &str = "([a-z_]+)";/).flatten

  {
    "debian-13" => { "id" => "debian", "version_id" => "13" },
    "ubuntu-26.04" => { "id" => "ubuntu", "version_id" => "26.04" }
  }.each do |name, os|
    describe name do
      path = Rails.root.join("config/rules/#{name}.yml")
      all = CisRules::RuleFile.parse(path.read).rules.map(&:definition)
      rules = all.select { |rule| rule.fact.match?(kernel) }

      define_method(:result) { |rule, fact| CisRules::Evaluator.call(rule, { rule.fact => fact }, os).result }

      it "has one rule for each kernel fact of the manifest" do
        expect(rules.map(&:fact)).to match_array(ConfigManifest.current.facts.map(&:key).grep(kernel))
        expect(rules.size).to eq(46)
      end

      it "is not readable, never a pass, without the fact: an agent from before it, or one that could not read it" do
        rules.each do |rule|
          unsupported = { "state" => "unsupported", "value" => nil, "reason" => "this agent version has no reader for this fact" }
          unreadable = { "state" => "unreadable", "value" => nil, "reason" => "permission denied" }
          expect([ nil, unsupported, unreadable ].map { |fact| result(rule, fact) }.uniq).to eq([ "not_readable" ]), rule.key
        end
      end

      it "calls a module off only when it is blocked or the kernel was built without it" do
        expect(words).to contain_exactly("loaded", "loaded_but_blocked", "built_in", "not_in_kernel", "blocked", "blacklisted", "not_blocked")
        rules.select { |rule| rule.fact.start_with?("kernel_module.") }.each do |rule|
          expect(words.select { |word| result(rule, ok_fact(word)) == "pass" }).to contain_exactly("blocked", "not_in_kernel"), rule.key
        end
      end

      it "passes the IPv6 rules, and no other, where the kernel has no IPv6" do
        ipv6 = rules.select { |rule| rule.fact.start_with?("sysctl.net.ipv6.") }
        expect(ipv6.size).to eq(8)
        expect(ipv6.map { |rule| result(rule, ok_fact("not_present")) }.uniq).to eq([ "pass" ])
        expect((rules - ipv6).map { |rule| result(rule, ok_fact("not_present")) }.uniq).to contain_exactly("fail", "not_readable") # not a module's word, and no number
      end

      it "adds these rules on import and leaves the others as they were" do
        before = YAML.safe_load(path.read).tap { |file| file["rules"].reject! { |rule| rule["fact"].match?(kernel) } }
        expect(CisRules::Import.call(before.to_json, actor: Audit::SYSTEM)).to be_ok
        EvaluationRun.delete_all
        result = CisRules::Import.call(path.read, actor: Audit::SYSTEM)
        expect(result).to have_attributes(ok?: true, created: match_array(rules.map(&:key)), versioned: [], enabled: [], disabled: [])
        expect(EvaluationRun.sole.scope["rule_ids"]).to match_array(CisRule.where(key: rules.map(&:key)).ids)
      end

      # The kernel also uses each interface's own value: with one of them looser, these rules pass (review of #599).
      it "names the setting it reads in the title of a rule an interface can differ from, and claims nothing of the host" do
        scoped = rules.select { |rule| rule.fact.match?(/\.conf\.(all|default)\.|\.ip_forward\z/) }
        expect(scoped.size).to eq(23)
        scoped.each { |rule| expect(rule.title).to match(/\A#{Regexp.escape(rule.fact.delete_prefix("sysctl."))} is (at most )?[01] \(an interface can (still )?(differ|forward)\)\z/) }
      end

      it "says on the forwarding and overlay rules that a container host needs them" do
        text = rules.index_by(&:fact).transform_values(&:remediation)
        %w[sysctl.net.ipv4.ip_forward sysctl.net.ipv4.conf.all.forwarding sysctl.net.ipv4.conf.default.forwarding kernel_module.overlay].each do |fact|
          expect(text.fetch(fact)).to include("Docker", "make an exception for")
        end
      end
    end
  end
end
