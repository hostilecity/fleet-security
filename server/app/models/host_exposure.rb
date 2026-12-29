# Why a host has its exposure points (VT-SCORES #262, VT-D04's score breakdown; mockup tiles.html#score), read for that
# host on its Vulnerabilities tab from what HostOpenFindings read, whatever its finding count: its open advisories, each in the
# worst bucket of its triaged findings with the KEV flag of any of them and the widest listener outside Ignorable, as
# host_compliance_counts counts them, then grouped into rows by bucket (known exploited apart; Fix available split
# into kernel steps and package upgrades), each with its advisories by severity and their points
# (VulnerabilityExposure::POINTS), and a row per listener kind for the points listening processes add. total is the
# summary's exposure_points for a scored host (a spec checks it).
class HostExposure
  Row = Data.define(:key, :label, :advisories, :severities, :points)

  WORST_LABELS = { 5 => "Needs attention", 4 => "Fix available", 3 => "Low risk, by a control", 2 => "Low risk", 1 => "Ignorable" }.freeze

  attr_reader :rows, :total

  # open: the host's HostOpenFindings, when the page has them.
  def initialize(host_id, open: HostOpenFindings.new(host_id))
    @rows = bucket_rows(open.exposed) + listener_rows(open.exposed)
    @total = @rows.sum(&:points)
  end

  # Advisories by severity, worst first: "1 high, 2 medium".
  def self.severity_words(severities) = Advisory::SEVERITIES.filter_map { |s| "#{severities[s]} #{s}" if severities[s].to_i.positive? }.join(", ")

  private

  # exposed: advisories alike, each kind with how many (HostOpenFindings::Exposed).
  def bucket_rows(exposed)
    groups = exposed.group_by do |x|
      [ -x.worst, x.kev && x.worst > 1 ? 0 : 1, x.worst == VulnerabilityExposure::WORST.fetch("fix") ? (x.kernel ? 0 : 1) : 0 ]
    end
    groups.sort.map do |(negative_worst, kev, step), list|
      worst = -negative_worst
      Row.new(key: "#{worst}-#{kev}-#{step}", label: label(worst, kev.zero?, step), **counts(list),
              points: list.sum { |x| x.advisories * VulnerabilityExposure.base_points(worst:, severity: x.severity, kev: x.kev) })
    end
  end

  def counts(list)
    { advisories: list.sum(&:advisories), severities: list.each_with_object(Hash.new(0)) { |x, sums| sums[x.severity] += x.advisories } }
  end

  def label(worst, kev, step)
    words = [ WORST_LABELS.fetch(worst) ]
    words << (step.zero? ? "a kernel step" : "package upgrades") if worst == VulnerabilityExposure::WORST.fetch("fix")
    words << "known exploited (doubled)" if kev
    words.join(", ")
  end

  def listener_rows(exposed)
    exposed.select { |x| x.listener && x.worst > 1 }.group_by(&:listener).sort_by { |listener, _| -listener }.map do |listener, list|
      Row.new(key: "listener-#{listener}", label: "Loaded by a process #{VulnerabilityExposure::LISTENER_NAMES.fetch(listener)} (added)",
              **counts(list), points: list.sum { |x| x.advisories * VulnerabilityExposure.listener_points(worst: x.worst, severity: x.severity, listener:) })
    end
  end
end
