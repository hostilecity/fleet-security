# Reads Prometheus' text format 0.0.4 as strictly as promtool check metrics does (OPS-METRICS #580): the format's own rules,
# and the naming rules promtool warns about that this server's metrics can break. Deploy CI runs the real promtool on
# ops/monitoring/metrics.example.txt.
module PrometheusFormat
  NAME = /[a-zA-Z_:][a-zA-Z0-9_:]*/
  LABEL = /([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\\n]|\\[\\"n])*)"/
  SAMPLE = /\A(#{NAME})(?:\{(#{LABEL}(?:,#{LABEL})*)\})? (-?\d+(?:\.\d+)?)\z/

  Family = Struct.new(:help, :type, :samples)

  module_function

  # { metric => Family with samples { labels => number } }. Raises ArgumentError at the first line that breaks a rule.
  def parse(text)
    raise ArgumentError, "the text does not end with a line feed" unless text.end_with?("\n")

    families = {}
    current = nil
    text.each_line(chomp: true) do |line|
      case line
      when /\A# HELP (#{NAME}) (\S.*)\z/
        raise ArgumentError, "a second HELP: #{line}" if families.key?($1)

        current = $1
        families[current] = Family.new($2, nil, {})
      when /\A# TYPE (#{NAME}) (gauge|counter)\z/
        raise ArgumentError, "TYPE is not right after its HELP: #{line}" unless current == $1 && families[$1].type.nil? && families[$1].samples.empty?

        families[$1].type = $2
      when SAMPLE
        name, labels, value = $1, $2.to_s.scan(LABEL), Float(line[/\S+\z/])
        raise ArgumentError, "a sample outside its family: #{line}" unless current == name && families[name].type
        raise ArgumentError, "a label twice: #{line}" unless labels.map(&:first).uniq.size == labels.size
        raise ArgumentError, "a series twice: #{line}" if families[name].samples.key?(labels.sort.to_h)

        families[name].samples[labels.sort.to_h] = value
      else raise ArgumentError, "not a line of the format: #{line.inspect}"
      end
    end
    families.each { |name, family| lint(name, family) }
  end

  def lint(name, family)
    raise ArgumentError, "#{name} has no samples" if family.samples.empty?
    raise ArgumentError, "#{name}: only a counter ends in _total" if (family.type == "counter") != name.end_with?("_total")
    raise ArgumentError, "#{name}: a time is in seconds" if name.match?(/_(minutes|hours|days|milliseconds)\z/)
  end
end
