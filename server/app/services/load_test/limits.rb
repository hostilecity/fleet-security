module LoadTest
  # What a test needs, and where it must stop (FR-S.8, ADR 0039). Plain Ruby: the app loads it as any other file, and the
  # load test's supervisor (lib/load_test), which runs without Rails, requires it.
  module Limits
    GB = 1024**3
    MB = 1024**2
    HOSTS = 1..10_000 # the sizes built so far
    TOGETHER = 1_000  # at once at the most: more than one process of agents can start (docs/backlog/specs/lt-herd.md)
    DATA = %w[realistic light].freeze
    MINUTES = [ 60, 240 ].freeze
    ARRIVALS = %w[gradual together offline].freeze # how the hosts come online; offline: no agents run, and no jobs

    DISK_RESERVE = 10 * GB
    DISK_OVERRUN = 1.5
    MEMORY_LEFT = 512 * MB     # under this, a test ends
    # What a test may need: 1,000 realistic hosts that all came at once took 2.1 GB at the most, with two web processes (2
    # cores, PostgreSQL 16). It is a sixth more. Each further web process is 150 MB, and gets 200.
    # So does each further job process.
    MEMORY_NEEDED = 5 * GB / 2
    # Without agents and jobs the same took 1.1 GB.
    MEMORY_NEEDED_OFFLINE = 3 * GB / 2
    MEMORY_PROCESS = 200 * MB
    MEMORY_MARGIN = 1 * GB     # kept for the real server when one starts
    SMALLEST_SERVER = { "gradual" => 6 * GB, "together" => 6 * GB, "offline" => 4 * GB }.freeze
    SLOW_SECONDS = 1
    SLOW_ANSWERS = 3
    UNANSWERED_SECONDS = 30
    STUCK_MINUTES = 10         # a set-up may take as long as it needs, but no step of it this long
    HOSTS_GONE = 2             # and this share of the hosts that were online at the start
    HOSTS_GONE_SHARE = 0.05

    module_function

    # Disk that stays free, whatever a test does: 10 GB, or a tenth of the disk if that is more.
    def disk_reserve(disk_bytes) = [ DISK_RESERVE, disk_bytes / 10 ].max

    # Measured up to 1,000 realistic hosts, about a tenth less (docs/backlog/specs/lt-larger.md).
    def disk_per_host(data) = data == "light" ? 32 * 1024 : 17 * MB / 10

    # What a test may use. Its copy runs as many web and job processes as the real server, and no job
    # process when the hosts stay offline.
    def memory_needed(arrival, web_processes, job_processes)
      more = [ web_processes - 2, 0 ].max
      return MEMORY_NEEDED_OFFLINE + (more * MEMORY_PROCESS) if arrival == "offline"

      MEMORY_NEEDED + ((more + job_processes - 1) * MEMORY_PROCESS)
    end

    def disk_needed(hosts, data) = GB + (hosts * disk_per_host(data))

    # The most hosts whose data fits, or none.
    def hosts_that_fit(data, disk_bytes:, disk_free_bytes:)
      room = disk_free_bytes - disk_reserve(disk_bytes) - GB
      [ room / disk_per_host(data), HOSTS.max ].min.then { |hosts| hosts if hosts >= HOSTS.min }
    end

    # About how long the set-up takes with its pauses, in seconds, on a server with slow cores: measured with a quarter of a
    # 2.1 GHz Xeon core (docs/backlog/specs/lt-fill.md). Start corrects it by this server's own last set-up.
    def setup_seconds(hosts, data) = 60 + (hosts * (data == "light" ? 0.07 : 0.45))

    # Why the test must end now, and the figure that says so, or nil. readings: seconds since the real server last answered,
    # how many answers in a row were slow, whether a process of the test ended, disk and memory in bytes, the minutes
    # since the set-up got on last (nil once it is done), and those of the test itself (nil until then).
    def broken(unanswered:, slow:, ended:, disk_bytes:, disk_free_bytes:, disk_used_bytes:, disk_needed_bytes:, memory_free_bytes:, stuck:, running:, minutes:)
      if unanswered >= UNANSWERED_SECONDS then [ "unanswered", nil ]
      elsif slow >= SLOW_ANSWERS then [ "slow", nil ]
      elsif disk_free_bytes < disk_reserve(disk_bytes) then [ "disk", disk_free_bytes ]
      elsif memory_free_bytes < MEMORY_LEFT then [ "memory", memory_free_bytes ]
      elsif ended then [ "process", nil ]
      elsif disk_used_bytes > disk_needed_bytes * DISK_OVERRUN then [ "disk_used", disk_used_bytes ]
      elsif stuck && stuck >= STUCK_MINUTES then [ "setup_stuck", STUCK_MINUTES ]
      elsif running && running >= minutes then [ "time", minutes ]
      end
    end

    # Whether too many of the hosts that were online at the start no longer are.
    def hosts_gone?(gone, online_at_start) = gone >= HOSTS_GONE && gone >= online_at_start * HOSTS_GONE_SHARE
  end
end
