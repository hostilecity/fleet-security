require "rails_helper"

# The mount rules of both starter files (CIS-MOUNTS, FR-6.9). A rule passes only on what an agent saw of process 1's mounts: a host
# whose agent does not know the facts is not readable, and a path that is not a mount fails with another value than one whose option is missing.
RSpec.describe "Mount rules (CIS-MOUNTS)" do
  mounts = /\Amount\./
  words = Rails.root.join("../agent/src/facts/mounts.rs").read.scan(/^const [A-Z_]+: &str = "([a-z_]+)";/).flatten
  single_partition = %w[home var var_tmp var_log var_log_audit]

  # What the agent's reader gives for the mount table the VM test captured from each stock cloud image; its facts/ubuntu_tests.rs writes
  # and checks both files.
  {
    "debian-13" => [ { "id" => "debian", "version_id" => "13" }, "debian-13-stock-mount-facts.json" ],
    "ubuntu-26.04" => [ { "id" => "ubuntu", "version_id" => "26.04" }, "ubuntu-26.04-stock-facts.json" ]
  }.each do |name, (os, stock)|
    describe name do
      path = Rails.root.join("config/rules/#{name}.yml")
      rules = CisRules::RuleFile.parse(path.read).rules.map(&:definition).select { |rule| rule.fact.match?(mounts) }
      partitions, options = rules.partition { |rule| rule.fact.end_with?(".partition") }

      define_method(:outcome) { |rule, fact| CisRules::Evaluator.call(rule, { rule.fact => fact }, os) }

      it "has one rule for each mount fact of the manifest" do
        expect(rules.map(&:fact)).to match_array(ConfigManifest.current.facts.map(&:key).grep(mounts))
        expect([ partitions.size, options.size ]).to eq([ 7, 19 ])
      end

      it "is not readable, never a pass, without the fact: an agent from before it, or one that could not read it" do
        rules.each do |rule|
          unsupported = { "state" => "unsupported", "value" => nil, "reason" => "this agent version has no reader for this fact" }
          unreadable = { "state" => "unreadable", "value" => nil, "reason" => "/proc/1/mountinfo does not exist" }
          expect([ nil, unsupported, unreadable ].map { |fact| outcome(rule, fact).result }.uniq).to eq([ "not_readable" ]), rule.key
        end
      end

      it "passes only a file system of its own, and only an option that is set" do
        expect(words).to contain_exactly("separate", "same_filesystem", "not_mounted", "set", "not_set")
        partitions.each { |rule| expect(words.select { |word| outcome(rule, ok_fact(word)).result == "pass" }).to eq([ "separate" ]), rule.key }
        options.each { |rule| expect(words.select { |word| outcome(rule, ok_fact(word)).result == "pass" }).to eq([ "set" ]), rule.key }
      end

      it "tells a missing mount from a missing option in the observed value" do
        options.each do |rule|
          expect(%w[not_mounted not_set].map { |word| outcome(rule, ok_fact(word)) }).to match([
            have_attributes(result: "fail", observed: "not_mounted"), have_attributes(result: "fail", observed: "not_set")
          ])
        end
      end

      it "passes 6 of the 26 on a stock image, which has one partition with /tmp and /dev/shm in memory" do
        facts = JSON.parse(Rails.root.join("spec/fixtures/cis_rules", stock).read)
        results = rules.to_h { |rule| [ rule.key.delete_prefix("ubuntu-2604-"), CisRules::Evaluator.call(rule, facts, os) ] }
        expect(results.select { |_, stock_outcome| stock_outcome.result == "pass" }.keys)
          .to match_array(%w[tmp-partition tmp-nodev tmp-nosuid dev-shm-partition dev-shm-nodev dev-shm-nosuid])
        failed = results.values.select { |stock_outcome| stock_outcome.result == "fail" }.map(&:observed).tally
        expect(failed).to eq("not_mounted" => 18, "not_set" => 2)
      end

      it "ranks no missing partition above low, and only nosuid where users write above that" do
        expect(partitions.map(&:severity).uniq).to eq([ "low" ])
        expect(options.reject { |rule| rule.severity == "low" }.to_h { |rule| [ rule.fact, rule.severity ] })
          .to eq(%w[tmp dev_shm home var_tmp].to_h { |at| [ "mount.#{at}.nosuid", "medium" ] })
      end

      # A mount below the path has options of its own, and noexec stops no script: such a host passes (review of #603).
      it "names the option in an option rule's title, and claims nothing of what is inside the directory" do
        options.each do |rule|
          at, option = rule.fact.delete_prefix("mount.").split(".")
          directory = { "dev_shm" => "/dev/shm" }.fetch(at) { "/#{at.tr("_", "/")}" }
          limit = option == "noexec" ? "scripts can still be run" : "a mount inside it can differ"
          expect(rule.title).to eq("#{directory} is mounted with #{option} (#{limit})")
          expect(rule.remediation).to include("A mount inside #{directory} has options of its own, which this rule does not read.")
        end
      end

      # tmp.mount has no [Install] section, so enabling it does nothing; when it is masked, enabling it fails (review of #603).
      it "says to unmask tmp.mount, not to enable it" do
        remediation = partitions.find { |rule| rule.fact == "mount.tmp.partition" }.remediation
        expect(remediation).to include("systemctl unmask tmp.mount")
        expect(remediation).not_to include("enable")
      end

      it "says on the partition rules a host with one partition fails that it can have an exception, and lists all 18 such rules in the docs" do
        partitions.select { |rule| single_partition.include?(rule.fact.split(".")[1]) }.each { |rule| expect(rule.remediation).to include("one partition on purpose, make an exception to this rule") }
        affected = rules.select { |rule| single_partition.include?(rule.fact.split(".")[1]) }.map { |rule| rule.key.delete_prefix("ubuntu-2604-") }
        expect(affected.size).to eq(18)
        listed = Rails.root.join("../docs/operations/cis-rules.md").read[/^One partition for everything:\n+```\n(.*?)```/m, 1].split
        expect(listed).to match_array(affected)
      end

      it "adds these rules on import and leaves the others as they were" do
        before = YAML.safe_load(path.read).tap { |file| file["rules"].reject! { |rule| rule["fact"].match?(mounts) } }
        expect(CisRules::Import.call(before.to_json, actor: Audit::SYSTEM)).to be_ok
        EvaluationRun.delete_all
        result = CisRules::Import.call(path.read, actor: Audit::SYSTEM)
        expect(result).to have_attributes(ok?: true, created: match_array(rules.map(&:key)), versioned: [], enabled: [], disabled: [])
        expect(EvaluationRun.sole.scope["rule_ids"]).to match_array(CisRule.where(key: rules.map(&:key)).ids)
      end
    end
  end
end
