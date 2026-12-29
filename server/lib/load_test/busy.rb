require "etc"
require_relative "paths"

module LoadTest
  # What was busy all the time in the last minute (FR-S.8, docs/backlog/specs/lt-larger.md): the copy's web processes, or
  # every processor core that the test may use. So a summary can say what gave out first, and says nothing when neither was
  # seen. Plain Ruby, from /proc: times are seconds.
  class Busy
    WINDOW = 60
    LOOKS = 20 # in it, at least
    CORES = 0.95 # of all that the test may use
    TICKS = Etc.sysconf(Etc::SC_CLK_TCK).to_f

    # web: the process that was started for the web server. It answers itself, or its children do.
    def initialize(web:)
      @web = web
      @looks = []
    end

    # Notes the processor time used until now, and whether each web process was at work: a thread of it ran, or was ready to.
    # Its processor time alone would not say so. Its threads take turns, and handing over costs a quarter of a core.
    def look(now)
      used = processes
      children = used.select { |_, process| process.fetch(:parent) == @web && process.fetch(:name).include?("puma") }.keys
      workers = children.empty? ? [ @web ] : children
      @looks << { at: now, all: used.sum { |_, process| process.fetch(:seconds) }, web: workers.all? { |pid| at_work?(pid) } }
      @looks.shift while @looks[1] && @looks[1].fetch(:at) <= now - WINDOW
    end

    # "web", "cores", or nil: neither, or not a whole minute of it yet.
    def busy
      first, last = @looks.first, @looks.last
      return if first.nil? || (seconds = last.fetch(:at) - first.fetch(:at)) < WINDOW

      return "cores" if cores && (last.fetch(:all) - first.fetch(:all)) / seconds >= cores * CORES

      "web" if @looks.size >= LOOKS && @looks.all? { |look| look.fetch(:web) }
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

    # Waiting for the database or for a request is not work.
    def at_work?(pid) = Dir["/proc/#{pid}/task/*/stat"].any? { |file| state(file) == "R" }

    def state(file)
      File.read(file)[/.*\) (\w)/m, 1]
    rescue SystemCallError # it ended
      nil
    end

    # How many the container may use, or nil when nothing says so.
    def cores
      @cores ||= File.read(Paths::PROCESSOR_LIMIT).split.then { |quota, period| quota == "max" ? Etc.nprocessors.to_f : quota.to_f / period.to_i }
    rescue SystemCallError
      nil
    end
  end
end
