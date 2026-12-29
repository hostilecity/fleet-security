require "etc"
require_relative "paths"

module LoadTest
  # What was busy all the time in the last minute (FR-S.8, docs/backlog/specs/lt-larger.md): the copy's web processes, or
  # every processor core that the test may use. So a summary can say what gave out first, and says nothing when neither was
  # seen. Plain Ruby, from /proc: times are seconds.
  class Busy
    WINDOW = 60
    # Of a processor, for a web process that has always something to do: it can use one, less what it waits for the database.
    WEB = 0.85
    CORES = 0.95 # of all that the test may use
    TICKS = Etc.sysconf(Etc::SC_CLK_TCK).to_f

    # web: the process that was started for the web server. It answers itself, or its children do.
    def initialize(web:)
      @web = web
      @looks = []
    end

    # Notes the processor time used until now.
    def look(now)
      used = processes
      children = used.select { |_, process| process.fetch(:parent) == @web && process.fetch(:name).include?("puma") }.keys
      workers = children.empty? ? [ @web ] : children
      @looks << { at: now, all: used.sum { |_, process| process.fetch(:seconds) }, web: used.slice(*workers).transform_values { |process| process.fetch(:seconds) } }
      @looks.shift while @looks[1] && @looks[1].fetch(:at) <= now - WINDOW
    end

    # "web", "cores", or nil: neither, or not a whole minute of it yet.
    def busy
      first, last = @looks.first, @looks.last
      return if first.nil? || (seconds = last.fetch(:at) - first.fetch(:at)) < WINDOW

      web = last.fetch(:web).map { |pid, used| (used - first.fetch(:web).fetch(pid, used)) / seconds }
      return "web" if web.any? && web.min >= WEB

      "cores" if cores && (last.fetch(:all) - first.fetch(:all)) / seconds >= cores * CORES
    end

    private

    # Every process in the container, by its id.
    def processes
      Dir["/proc/[0-9]*/stat"].to_h do |file|
        pid, name, rest = File.read(file).match(/\A(\d+) \((.*)\) (.*)\z/m).captures
        fields = rest.split
        [ pid.to_i, { name:, parent: fields[1].to_i, seconds: (fields[11].to_i + fields[12].to_i) / TICKS } ]
      rescue SystemCallError # it ended
        [ nil, { name: "", parent: nil, seconds: 0 } ]
      end
    end

    # How many the container may use, or nil when nothing says so.
    def cores
      @cores ||= File.read(Paths::PROCESSOR_LIMIT).split.then { |quota, period| quota == "max" ? Etc.nprocessors.to_f : quota.to_f / period.to_i }
    rescue SystemCallError
      nil
    end
  end
end
