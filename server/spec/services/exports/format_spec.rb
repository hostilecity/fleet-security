require "rails_helper"

# The lines of an export (EXPORT-CSV #556, FR-6.7): text is hostile, and a spreadsheet must not run it.
RSpec.describe Exports::Format do
  def csv(*values) = described_class::Csv.new(%w[a]).rows([ values ])

  it "puts text that starts as a formula behind an apostrophe" do
    { "=1+1" => "'=1+1", "+1" => "'+1", "-1" => "'-1", "@SUM(A1)" => "'@SUM(A1)", "  =1+1" => "  '=1+1", "\t=1+1" => "\t'=1+1", "\r=1" => "\r'=1", "\u00a0=1" => "\u00a0'=1",
      "\u200b=1" => "\u200b'=1", "\uFF1D1+1" => "'\uFF1D1+1", "\uFE661" => "'\uFE661", "\uFE62 1" => "'\uFE62 1", "\uFE63 1" => "'\uFE63 1", "\uFE6Bx" => "'\uFE6Bx", "\"=1+1" => "\"'=1+1", "a;=1+1" => "a;'=1+1", "a\t@x" => "a\t'@x", "a\n\n=1" => "a\n\n'=1", "a;;=1" => "a;;'=1" }.each do |text, safe|
      expect(described_class::Csv.safe(text)).to eq(safe), text.inspect
    end
  end

  it "leaves other text as it is" do
    [ "", "vm-01.example.lan", "3.5.0-1+deb13u1", "a=b", "1:2.3~rc1-4", "it's; fine", "a, -b", "日本", "x\ny" ].each { |text| expect(described_class::Csv.safe(text)).to eq(text) }
  end

  it "starts no cell as a formula, whatever separator the spreadsheet splits at" do
    parts = [ "=", "+", "-", "@", ";", "\t", ",", "\"", "'", "\n", "\r", " ", "a", "1", "\u00a0" ]
    random = Random.new(556)
    2_000.times do
      text = Array.new(random.rand(1..8)) { parts.sample(random:) }.join
      expect(parse_csv(csv(text))).to eq([ [ described_class::Csv.safe(text) ] ])
      [ ";", "\t" ].each { |separator| expect(csv(text).split(/[#{separator}\r\n]/)).to all(satisfy(text.inspect) { |cell| !cell.match?(/\A[\s"\u00a0]*[=+\-@]/) }) }
    end
  end

  it "takes a time in step with the length of the text" do
    seconds = ->(size) { ActiveSupport::Benchmark.realtime { described_class::Csv.safe(("\t" * size) + "=") } }
    seconds.(1_000)
    expect(seconds.(200_000)).to be < 1
  end

  it "writes each kind of value, and nothing for one that is not known" do
    time = Time.utc(2026, 12, 28, 4, 5, 6)
    row = [ nil, 0, 0.25, true, false, "a \"b\"", time, Date.new(2026, 1, 2), %w[x =y], { "k" => [ nil, 1 ] } ]
    expect(csv(*row)).to eq(%(,0,0.25,true,false,"a ""b""",2026-12-28T04:05:06Z,2026-01-02,"x; '=y","{""k"":[null,1]}"\r\n))
    expect { csv(:symbol) }.to raise_error(ArgumentError, "no cell for Symbol")
    lines = described_class::JsonLines.new(("a".."j").to_a)
    expect(lines.header).to eq("")
    expect(JSON.parse(lines.rows([ row ])).values).to eq([ nil, 0, 0.25, true, false, "a \"b\"", "2026-12-28T04:05:06Z", "2026-01-02", %w[x =y], { "k" => [ nil, 1 ] } ])
  end
end
