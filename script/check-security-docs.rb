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
# 3. what follows a path, in backticks or double quotes, is not in that file. After a *_spec.rb a quoted name must be on
#    an `it` line, and after a .rs file a lower_case name must be a function;
# 4. a row of a "Claim | Code | Proven by" table names no file in Code, or neither a file nor "None" in Proven by;
# 5. a field of the "Field | Why" table is not in the data dictionary;
# 6. agent code outside tests opens a listening socket (TcpListener and the like), which the overview says it never does.
#
# It cannot tell whether a sentence is right. It makes sure that what the sentence rests on is still there to be read.

require "tmpdir"
require "fileutils"

class SecurityDocsCheck
  DOCUMENTS = [ "docs/security/*.md", "SECURITY.md" ].freeze
  REPOSITORY_PATH = %r{\A(?:server|agent|script|ops|docs|\.github)/[\w./-]+\.\w+\z}
  TOKEN = /`([^`\n]+)`|"([^"\n]+)"/
  LISTENERS = /\b(?:TcpListener|UdpSocket|UnixListener|UnixDatagram::bind|libc::listen|libc::accept4?)\b/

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
      citations(path, line, number) unless path == "docs/security/data-dictionary.md"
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

  def citations(path, line, number)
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
      elsif cited && !evidence?(cited, code, quoted)
        problem(path, number, "#{cited} does not have #{(code || quoted).inspect}")
      end
    end
  end

  def evidence?(path, code, quoted)
    text = read(path)
    if quoted && path.end_with?("_spec.rb") then text.each_line.any? { |line| line.match?(/^\s*it "/) && line.include?(quoted) }
    elsif code&.match?(/\A[a-z][a-z0-9_]*\z/) && path.end_with?(".rs") then text.match?(/\bfn #{code}\b/)
    else text.include?(code || quoted)
    end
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
    sources = Dir[File.join(@root, "agent/src/**/*.rs")].reject { |path| path.match?(%r{/(?:\w*tests|test_support)(?:\.rs|/)}) }
    problem("agent/src", 0, "has no source to check for listening sockets") if sources.empty?
    sources.each do |path|
      name = path.delete_prefix("#{@root}/")
      # A test module runs from its attribute to the closing brace in column 0; it is blanked, so line numbers stay.
      text = read(name).gsub(/^#\[cfg\(test\)\]\n(?:#\[[^\n]*\n)*(?:pub(?:\([^)]*\))? )?mod \w+ \{\n.*?^\}/m) { |tests| "\n" * tests.count("\n") }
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
    "agent/src/a.rs" => "fn run() {}\n#[cfg(test)]\nmod tests {\n    use std::net::TcpListener;\n    fn a_test() {}\n    fn another_test() {}\n}\n"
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
