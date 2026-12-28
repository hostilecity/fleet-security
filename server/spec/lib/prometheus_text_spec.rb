require "rails_helper"

# lib/prometheus_text.rb (OPS-METRICS #580): Prometheus' text format, and the spec's own reader of it.
RSpec.describe PrometheusText do
  def family(name = "a_metric", help: "What it is.", samples: { {} => 1 }) = PrometheusText::Family.new(name:, help:, samples:)

  it "writes HELP, TYPE and the samples of each family, and escapes what the format needs" do
    text = described_class.render([ family(help: "One\ntwo \\ \"three\"", samples: { { a: "x\"y\\z\nw", b: 2 } => 1.5, {} => Time.utc(2026, 12, 1) }), family("b") ])
    expect(text).to eq(<<~'TEXT')
      # HELP a_metric One\ntwo \\ "three"
      # TYPE a_metric gauge
      a_metric{a="x\"y\\z\nw",b="2"} 1.5
      a_metric 1796083200
      # HELP b What it is.
      # TYPE b gauge
      b 1
    TEXT
    expect(PrometheusFormat.parse(text).keys).to eq(%w[a_metric b])
  end

  it "leaves out a value that is not known, and a family with none, never writing a zero" do
    text = described_class.render([ family(samples: { { a: 1 } => nil, { a: 2 } => 0 }) ])
    expect(PrometheusFormat.parse(text)["a_metric"].samples).to eq({ "a" => "2" } => 0)
    expect(described_class.render([ family(samples: {}), family(samples: { {} => nil }) ])).to eq("")
  end

  it "is read by a reader that refuses what the format does not allow" do
    head = "# HELP a A.\n# TYPE a gauge\n"
    expect(PrometheusFormat.parse("#{head}a 1\n")["a"].samples).to eq({} => 1.0)
    [ "#{head}a 1", "a 1\n", "#{head}b 1\n", "#{head}a 1\na 1\n", "#{head}a{b=\"1\",b=\"2\"} 1\n", "#{head}a{b=1} 1\n", "#{head}a one\n", "#{head}a  1\n", "#{head}a 1\n\n",
      head, "# TYPE a gauge\na 1\n", "#{head}a 1\n#{head}a 1\n", "# HELP a_total A.\n# TYPE a_total gauge\na_total 1\n", "# HELP a_days A.\n# TYPE a_days gauge\na_days 1\n" ].each do |text|
      expect { PrometheusFormat.parse(text) }.to raise_error(ArgumentError), text
    end
  end
end
