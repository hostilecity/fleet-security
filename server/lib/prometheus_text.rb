# Prometheus' text exposition format, version 0.0.4 (OPS-METRICS #580): each family's HELP and TYPE lines, then its samples.
# https://prometheus.io/docs/instrumenting/exposition_formats/
module PrometheusText
  # One metric. samples: { labels => value }, labels a Hash ({} for none), value an Integer, a Float or a Time (in seconds).
  Family = Data.define(:name, :help, :samples) do
    def initialize(name:, help:, samples:) = super(name:, help:, samples: samples.compact)
  end

  LABEL_ESCAPES = { "\\" => "\\\\", "\"" => "\\\"", "\n" => "\\n" }.freeze
  HELP_ESCAPES = LABEL_ESCAPES.except("\"").freeze

  module_function

  # Every family is a gauge: a count now, a time or a state. One with no samples is left out: what is not known has no
  # series, never a zero.
  def render(families)
    families.reject { |family| family.samples.empty? }.map { |family| render_family(family) }.join
  end

  def render_family(family)
    lines = family.samples.map { |labels, value| "#{family.name}#{render_labels(labels)} #{render_value(value)}\n" }
    "# HELP #{family.name} #{family.help.gsub(/[\\\n]/, HELP_ESCAPES)}\n# TYPE #{family.name} gauge\n#{lines.join}"
  end

  def render_labels(labels)
    return "" if labels.empty?

    "{#{labels.map { |name, value| "#{name}=\"#{value.to_s.gsub(/[\\"\n]/, LABEL_ESCAPES)}\"" }.join(',')}}"
  end

  def render_value(value) = (value.is_a?(Time) ? value.to_i : value).to_s
end
