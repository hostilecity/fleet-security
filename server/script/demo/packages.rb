module FleetDemo
  # What a demo host has installed: the packages of its groups (data/*.packages) at the versions its last upgrade gave it, and its kernels.
  #
  # A package's fixed versions are numbered from its first one, as the distributions number theirs (3.5.1-1+deb13u1, then +deb13u2), one per
  # advisory with a fix, in the order they came out. So a host's versions follow from one number: how many days ago it was last upgraded.
  class Packages
    Row = Data.define(:name, :version, :architecture, :source)
    FILES = { debian: "debian-13.packages", ubuntu: "ubuntu-26.04.packages" }.freeze
    KERNEL_SOURCES = { debian: "linux-signed-amd64", ubuntu: "linux-signed" }.freeze

    attr_reader :distribution

    def self.for(distribution) = (@all ||= {})[distribution] ||= new(distribution)

    def initialize(distribution)
      @distribution = distribution
      @groups = read(DATA.join(FILES.fetch(distribution)))
    end

    # The fixed version of a source after `count` fixes: nil for none.
    def fixed(source, count) = count.zero? ? nil : bump(first_version(source), count)

    def first_version(source) = @groups.each_value.lazy.flat_map(&:itself).find { |row| row.source == source }&.version || raise(KeyError, "no #{source} on #{distribution}")

    def source?(source) = source == "linux" || @groups.each_value.any? { |rows| rows.any? { |row| row.source == source } }

    # The packages of a host upgraded `level` days ago. pro: fixes from Ubuntu Pro too. kernels: Advisories::Kernel list, installed.
    def installed(groups:, level:, kernels:, pro: false)
      rows = [ "base", *groups ].flat_map { |group| @groups.fetch(group) }.uniq(&:name).map do |row|
        version = bump(row.version, Advisories.fixes(distribution, row.source, level))
        version = "#{version}+esm1" if pro && Advisories.pro_fix?(row.source, level)
        row.with(version:)
      end
      (rows + kernels.flat_map { |kernel| kernel_packages(kernel) } + metapackages(kernels.last)).sort_by(&:name).map { |row| row.to_h.stringify_keys }
    end

    def names(groups) = [ "base", *groups ].flat_map { |group| @groups.fetch(group).map(&:name) }.uniq

    def bump(version, count)
      count.times { version = distribution == :debian ? debian(version) : ubuntu(version) }
      version
    end

    private

    # { group => [Row] }
    def read(path)
      group = nil
      path.each_line(chomp: true).with_object({}) do |line, groups|
        next if line.empty? || line.start_with?("#")
        next groups[group = line[1..-2]] = [] if line.start_with?("[")

        source, version, *names = line.split
        architecture = names.first == "*" ? names.shift && "all" : "amd64"
        groups[group].concat(names.map { |name| Row.new(name:, version:, architecture:, source:) })
      end
    end

    def debian(version) = version.match?(/[+~]deb13u\d+\z/) ? version.sub(/\d+\z/) { |n| n.to_i + 1 } : "#{version}+deb13u1"

    def ubuntu(version)
      case version
      when /ubuntu\d+\z/ then "#{version}.1"
      when /ubuntu[\d.]+\z/ then version.sub(/\d+\z/) { |n| n.to_i + 1 }
      else "#{version.sub(/build\d+\z/, '')}ubuntu0.1"
      end
    end

    def kernel_packages(kernel)
      image = Row.new(name: "linux-image-#{kernel.release}", version: kernel.version, architecture: "amd64", source: KERNEL_SOURCES.fetch(distribution))
      distribution == :debian ? [ image ] : [ image, Row.new(name: "linux-modules-#{kernel.release}", version: kernel.version, architecture: "amd64", source: "linux") ]
    end

    def metapackages(kernel)
      return [ Row.new(name: "linux-image-amd64", version: kernel.version, architecture: "amd64", source: "linux-signed-amd64") ] if distribution == :debian

      [ Row.new(name: "linux-image-generic", version: kernel.version, architecture: "amd64", source: "linux-meta") ]
    end
  end
end
