# What a host's SBOM says (SBOM-EXPORT #570, FR-6.7): its installed packages as its latest package report gave them, or why
# there is no SBOM. An SBOM is read as the whole list, by tools that know nothing of this server, so it exists only when the
# latest report of the host's current machine listed the packages. The packages API still gives the last list that could be
# read after one that could not, with a flag; here that is an error.
#
# Everything is read before the first byte is sent, in the same number of statements whatever the number of packages: a
# failure is then an error answer and never half a document. The rows are bounded (20,000 packages in a report).
class HostSbom
  # Why there is none, in the order they are checked, with the packages API's names where it has them.
  REASONS = {
    "reenrolled" => "The host was re-enrolled, and its new machine has not sent a package report yet.",
    "no_package_report" => "The host has not sent a package report yet.",
    "unsupported_package_manager" => "The host's package manager is not supported, so its packages are not known.",
    "package_database_unreadable" => "The host's latest package report could not read the package database, so its packages are not known now.",
    "no_packages_reported" => "The host's latest package report lists no packages, which no dpkg host can have.",
    "distribution_unknown" => "The host's current machine has not reported its distribution, which every package URL names."
  }.freeze
  # An os-release ID (os-release(5)): the namespace of every package URL.
  OS_ID = /\A[a-z0-9][a-z0-9._-]{0,63}\z/

  # vendor: the allow-listed vendor repository the agent found the package in (Baselines::Repository), nil when none is known.
  Package = Data.define(:name, :architecture, :version, :source, :vendor, :purl)

  class Incomplete < StandardError; end

  attr_reader :host_id, :hostname, :enrollment_state, :os_id, :os_version, :reported_at, :received_at, :report_id, :skipped_count, :unavailable, :caveats

  # The SBOM of any host, retired included, or nil for an unknown id. unavailable is a key of REASONS when there is none.
  def self.find(id, now: Time.current)
    row = Host.where(id:).left_joins(:inventory, :host_config).joins("LEFT JOIN host_package_sets ON host_package_sets.host_id = hosts.id").pick(*COLUMNS)
    row && new(row, now)
  end

  # reported_at: when the report's facts were true at the latest, as BaselineEvaluation dates a config report. An agent's clock
  # can be ahead, and it sends a failed report again with its first body.
  COLUMNS = [
    "hosts.id", "hosts.hostname", "hosts.enrollment_state",
    "host_package_sets.manager", "host_package_sets.package_set_id", "host_package_sets.package_count", "jsonb_array_length(host_package_sets.skipped)",
    "LEAST(host_package_sets.collected_at, host_package_sets.received_at)", "host_package_sets.received_at", "host_package_sets.report_id",
    HostEvidence.superseded_sql(host_id: "hosts.id", state: "hosts.enrollment_state", times: %w[host_package_sets.received_at]),
    *BaselineEvaluation.columns("host_configs"), HostDistribution::SELECT_SQL # its three values
  ].map { |sql| Arel.sql(sql) }.freeze
  private_constant :COLUMNS

  def initialize(row, now)
    @host_id, @hostname, @enrollment_state, manager, @set_id, @count, @skipped_count, @reported_at, @received_at, @report_id, superseded, facts, facts_current, facts_dated_at, *distribution = row
    distribution = HostDistribution.build(*distribution, enrollment_state:)
    @os_id = distribution&.dig("id")&.downcase
    @os_version = distribution&.dig("version_id").presence
    @unavailable = reason(manager, superseded)
    return if unavailable

    @baseline = BaselineEvaluation.new(os: distribution, facts: (facts if facts_current), dated_at: facts_dated_at, now:)
    @vendors_known = facts_current && @baseline.in_profile? && !@baseline.old? && facts&.dig("apt.vendor_packages", "state") == "ok"
    load(now)
  end

  # Whether the packages of vendor repositories could be told from the others: a current config report says which they are.
  def vendors_known? = @vendors_known || false

  # Whether the server knows of installed software that is not listed here.
  def incomplete? = skipped_count.positive? || caveats.include?("snaps_installed")

  # The packages, by name and architecture, each made as it is asked for.
  def packages
    return enum_for(:packages) { @rows.size } unless block_given?

    distro = [ os_id, os_version ].compact.join("-")
    vendors = @baseline.vendor_packages
    @rows.each do |name, architecture, version, source|
      source ||= name
      vendor = vendors[[ name, architecture, version ]]
      purl = PackageUrl.deb(namespace: os_id, name:, version:, arch: architecture, distro:, repository_url: vendor && self.class.repository_url(vendor), upstream: source)
      yield Package.new(name:, architecture:, version:, source:, vendor:, purl:)
    end
  end

  def self.repository_url(vendor) = "https://#{vendor.host}/#{vendor.path}"

  private

  def reason(manager, superseded)
    return "reenrolled" if superseded
    return "no_package_report" if manager.nil?
    return "unsupported_package_manager" if manager == "unsupported"
    return "package_database_unreadable" if manager == "unreadable"
    return "no_packages_reported" if @count.zero?

    "distribution_unknown" unless os_id&.match?(OS_ID)
  end

  # A stored set never changes (ADR 0028), so it can be read after the host's row. One that is not whole is a server fault.
  def load(now)
    @rows = PackageChunkEntry.where(package_chunk_id: PackageStore.chunk_ids_of(@set_id)).order(:name, :architecture).pluck(:name, :architecture, :version, :source)
    raise Incomplete, "host #{host_id}: package set #{@set_id.inspect} has #{@rows.size} of #{@count} packages" unless @rows.size == @count

    state = HostComplianceRead.for_hosts([ host_id ], fleet: HostComplianceRead::Fleet.load, now:).fetch(host_id).vulnerability_state
    @caveats = state["caveats"].map { |caveat| caveat["code"] } & HostComplianceRead::PACKAGE_CAVEATS
  end
end
