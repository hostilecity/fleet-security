#!/usr/bin/env ruby
# frozen_string_literal: true

# Keeps the security documents for reviewers (docs/security/) tied to the code (TRUST-PACK, FR-6.15). Server CI runs it
# on every pull request, whatever the pull request changes, because a renamed test can be anywhere.
#
#   ruby script/check-security-docs.rb [repository root]
#   ruby script/check-security-docs.rb --self-test
#
# It fails when:
#
# 1. a relative link in docs/security/ or SECURITY.md leads to no file, or to no heading of it;
# 2. a repository path in backticks is no file;
# 3. what follows a path, in backticks or double quotes, is not in that file, or only in a comment. After a *_spec.rb a
#    quoted name must be on an `it` line. After a .rs file a lower_case name must be a function, and in "Proven by" a
#    test that runs: #[test] and not #[ignore]. After a systemd unit it must be a whole line, and the only one that
#    sets that option. Not noticed: a test switched off otherwise (skip, xdescribe, #[cfg]), spaces around a unit's "=",
#    and another option that widens the unit;
# 4. a row of a "Claim | Code | Proven by" table names no file in Code, or neither a file nor "None" in Proven by;
# 5. a field of the "Field | Why" table is not in the data dictionary;
# 6. agent code outside tests opens a listening socket (TcpListener and the like), which the overview says it never does.
#    This is a search of the source for the usual ways, not a proof.
#
# It cannot tell whether a sentence is right. It makes sure that what the sentence rests on is still there to be read.

require "tmpdir"
require "fileutils"

class SecurityDocsCheck
  DOCUMENTS = [ "docs/security/*.md", "SECURITY.md" ].freeze
  REPOSITORY_PATH = %r{\A(?:server|agent|script|ops|docs|\.github)/[\w./-]+\.\w+\z}
  TOKEN = /`([^`\n]+)`|"([^"\n]+)"/
  LISTENERS = /\b(?:TcpListener|UdpSocket|UnixListener|UnixDatagram::bind|libc::bind|libc::listen|libc::accept4?)\b/

  attr_reader :problems

  def initialize(root)
    @root = root
    @problems = []
  end

  def run
    documents = DOCUMENTS.flat_map { |pattern| Dir[File.join(@root, pattern)] }.sort
    problem("docs/security", 0, "holds no document") if documents.size < 2
    documents.each { |path| document(path.delete_prefix("#{@root}/")) }
    listeners
    self
  end

  private

  def problem(file, line, message) = @problems << "#{file}:#{line}: #{message}"

  def read(path) = (@texts ||= {})[path] ||= File.read(File.join(@root, path), encoding: "UTF-8")

  def file?(path) = File.file?(File.join(@root, path))

  def document(path)
    table = nil
    read(path).each_line(chomp: true).with_index(1) do |line, number|
      links(path, line, number)
      citations(path, line, number, claims: line.start_with?("|") && table&.at(2) == "Proven by") unless path == "docs/security/data-dictionary.md"
      cells = line.start_with?("|") ? line.split("|").drop(1).map(&:strip) : nil
      if cells.nil? then table = nil
      elsif table.nil? then table = cells
      elsif !cells.first.match?(/\A-+\z/) then row(path, number, table, cells)
      end
    end
  end

  def links(path, line, number)
    line.scan(/\]\(([^)\s]+)\)/).flatten.each do |target|
      next if target.match?(/\A[a-z]+:/)

      name, anchor = target.split("#", 2)
      linked = name.empty? ? path : File.expand_path(name, "/#{File.dirname(path)}").delete_prefix("/")
      if !File.exist?(File.join(@root, linked)) then problem(path, number, "links to #{target}, which is not there")
      elsif anchor && !anchors(linked).include?(anchor) then problem(path, number, "links to #{target}, but #{linked} has no such heading")
      end
    end
  end

  # As GitHub makes them: lower case, punctuation dropped, spaces to hyphens.
  def anchors(path) = read(path).scan(/^#+ +(.+?) *$/).flatten.map { |heading| heading.gsub(/\]\([^)]*\)/, "").downcase.gsub(/[^\p{Word}\- ]/, "").tr(" ", "-") }

  # In a table of claims, what is right of the third bar proves the claim.
  def citations(path, line, number, claims:)
    proof = claims ? line.index("|", line.index("|", line.index("|") + 1) + 1) : line.length
    cited = nil
    finish = 0
    line.scan(TOKEN) do |code, quoted|
      match = Regexp.last_match
      cited = nil unless line[finish...match.begin(0)].match?(/\A[\s,]*\z/)
      finish = match.end(0)
      if code&.match?(REPOSITORY_PATH)
        cited = code
        next if file?(code)

        problem(path, number, "cites #{code}, which is not a file")
        cited = nil
      elsif cited && !evidence?(cited, code, quoted, proof: match.begin(0) > proof)
        problem(path, number, "#{cited} does not have #{(code || quoted).inspect}")
      end
    end
  end

  def evidence?(path, code, quoted, proof:)
    lines = read(path).lines(chomp: true)
    if quoted && path.end_with?("_spec.rb") then lines.any? { |line| line.match?(/^\s*it "/) && line.include?(quoted) }
    elsif code&.match?(/\A[a-z][a-z0-9_]*\z/) && path.end_with?(".rs") then function?(lines, code, test: proof)
    elsif path.end_with?(".service") then lines.select { |line| line.start_with?("#{code.to_s[/\A\w+=/]}") && line.match?(/\A\w+=/) } == [ code ]
    else lines.any? { |line| line.include?(code || quoted) && !line.match?(%r{\A\s*(?:#|//|-- )}) }
    end
  end

  def function?(lines, name, test:)
    at = lines.index { |line| line.match?(/\A\s*(?:pub(?:\([^)]*\))? )?(?:const |async |unsafe )*fn #{name}\b/) } or return false
    attributes = lines[0...at].reverse.take_while { |line| line.match?(%r{\A\s*(?:#\[|//)}) }.map(&:strip)
    !test || (attributes.include?("#[test]") && attributes.none? { |line| line.start_with?("#[ignore") })
  end

  def row(path, number, header, cells)
    case header.first(3)
    when [ "Claim", "Code", "Proven by" ]
      problem(path, number, "a claim without a file in Code") unless path?(cells[1])
      problem(path, number, "a claim without a file, or None, in Proven by") unless path?(cells[2]) || cells[2].to_s.start_with?("None")
    when [ "Field", "Why" ]
      dictionary = read("docs/security/data-dictionary.md")
      cells[0].scan(/`([^`]+)`/).flatten.each do |field|
        problem(path, number, "the data dictionary has no field #{field}") unless dictionary.match?(/^\| `(?:[^`|]*[.\]])?#{Regexp.escape(field)}` \|/)
      end
    end
  end

  def path?(cell) = cell.to_s.scan(/`([^`]+)`/).flatten.any? { |code| code.match?(REPOSITORY_PATH) }

  def listeners
    # Files of tests by name; that they are compiled for tests only is checked where they are declared, below.
    tests, sources = Dir[File.join(@root, "agent/src/**/*.rs")].partition { |path| path.match?(%r{/(?:\w*tests|test_support)(?:\.rs|/)}) }
    modules = tests.map { |path| path[%r{/(\w*tests|test_support)(?:\.rs|/)}, 1] }.uniq
    problem("agent/src", 0, "has no source to check for listening sockets") if sources.empty?
    sources.each do |path|
      name = path.delete_prefix("#{@root}/")
      # A test module runs from its attribute to the closing brace in column 0; it is blanked, so line numbers stay.
      text = read(name).gsub(/^#\[cfg\(test\)\]\n(?:#\[[^\n]*\n)*(?:pub(?:\([^)]*\))? )?mod \w+ \{\n.*?^\}/m) { |tests| "\n" * tests.count("\n") }
      text.scan(/((?:^[ \t]*#\[[^\n]*\n)*)^[ \t]*(?:pub(?:\([^)]*\))? )?mod (\w+);/) do |attributes, declared|
        problem(name, 0, "declares #{declared} outside tests; it is not checked for listening sockets") if modules.include?(declared) && !attributes.include?("cfg(test)")
      end
      text.each_line.with_index(1) do |line, number|
        problem(name, number, "opens a listening socket; the security overview says that no agent code does") if line.sub(%r{//.*}, "").match?(LISTENERS)
      end
    end
  end
end

def self_test
  overview = <<~MARKDOWN
    # Overview

    See [the dictionary](data-dictionary.md) and [below](#two-words).

    ## Two words

    | Claim | Code | Proven by |
    |---|---|---|
    | It is so | `server/app/a.rb` `limit: 5` | `server/spec/a_spec.rb` "does a thing" "does another"; `agent/src/a.rs` `a_test`, `another_test` |
    | It is locked in | `agent/src/a.service` `Safe=yes`, `agent/src/a.rs` `run` | None |
    | It is so too | `server/app/a.rb` | None |

    | Field | Why |
    |---|---|
    | `name`, `list[].name` | It names |
  MARKDOWN
  files = {
    "docs/security/README.md" => overview,
    "docs/security/data-dictionary.md" => "| `name` | string |\n| `a.list[].name` | string |\n",
    "server/app/a.rb" => "limit: 5\n",
    "server/spec/a_spec.rb" => "it \"does a thing\" do\nend\n  it \"does another\" do\n  end\n# it no longer does this\n",
    "agent/src/a.rs" => "fn run() {}\n#[cfg(test)]\nmod tests {\n    use std::net::TcpListener;\n    #[test]\n    fn a_test() {}\n    // Why.\n    #[test]\n    fn another_test() {}\n}\n",
    "agent/src/a.service" => "[Service]\nSafe=yes\nSafer=no\n"
  }
  problems = lambda do |changes|
    Dir.mktmpdir do |root|
      files.merge(changes).each do |path, text|
        FileUtils.mkdir_p(File.dirname(File.join(root, path)))
        File.write(File.join(root, path), text)
      end
      SecurityDocsCheck.new(root).run.problems
    end
  end
  change = ->(from, to) { { "docs/security/README.md" => overview.sub(from, to).tap { |text| raise "nothing changed: #{from}" if text == overview } } }

  raise "refused good documents: #{problems.({})}" unless problems.({}).empty?

  {
    "a missing link" => change.("(data-dictionary.md)", "(gone.md)"),
    "a missing heading" => change.("#two-words", "#three-words"),
    "a missing file" => change.("`server/app/a.rb` `limit: 5`", "`server/app/b.rb`"),
    "a changed line" => { "server/app/a.rb" => "limit: 6\n" },
    "a renamed test" => change.("does another", "does nothing"),
    "a test that is only a comment" => change.("does another", "no longer does this"),
    "a renamed Rust test" => change.("another_test", "a_missing_test"),
    "a line that is commented out" => { "server/app/a.rb" => "# limit: 5\n" },
    "a Rust test that is only a comment" => { "agent/src/a.rs" => files["agent/src/a.rs"].sub("    fn a_test", "    // fn a_test") },
    "a Rust test that is ignored" => { "agent/src/a.rs" => files["agent/src/a.rs"].sub("#[test]\n    fn a_test", "#[test]\n    #[ignore = \"slow\"]\n    fn a_test") },
    "a Rust function that is no test, as proof" => change.("another_test", "run"),
    "a unit's option commented out" => { "agent/src/a.service" => "[Service]\n#Safe=yes\n" },
    "a unit's option widened" => { "agent/src/a.service" => "[Service]\nSafe=yes more\n" },
    "a unit's option set twice" => { "agent/src/a.service" => "[Service]\nSafe=yes\nSafe=no\n" },
    "a test module compiled into the agent" => { "agent/src/b.rs" => "mod test_support;\n", "agent/src/test_support.rs" => "" },
    "a claim without code" => change.("`server/app/a.rb` | None", "the server | None"),
    "a claim without proof" => change.("| None |", "| trust us |"),
    "an unknown field" => change.("`list[].name`", "`list[].size`"),
    "a listening socket" => { "agent/src/b.rs" => "#[cfg(test)]\nmod tests {\n}\nfn run() { std::net::TcpListener::bind(\"[::]:1\"); }\n" }
  }.each { |name, changes| raise "accepted #{name}" if problems.(changes).empty? }
  puts "check-security-docs self-test: ok"
end

if ARGV == [ "--self-test" ]
  self_test
else
  check = SecurityDocsCheck.new(File.expand_path(ARGV.fetch(0, File.join(__dir__, "..")))).run
  abort((check.problems + [ "#{check.problems.size} problem(s) in the security documents" ]).join("\n")) if check.problems.any?
  puts "The security documents agree with the files they cite"
end
