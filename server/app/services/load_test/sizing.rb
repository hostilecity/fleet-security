module LoadTest
  # Whether this server is large enough for a test of so many active hosts (FR-S.8, ADR 0039, docs/backlog/specs/lt-warning.md).
  # Plain Ruby. It only warns: with too little, fewer hosts stay online. What a test may not take from the real server is
  # Start's to refuse.
  #
  # Every figure is an estimate from one server with 2 cores (ADR 0039, Measurements), so the page says "about".
  class Sizing
    GB = Limits::GB
    HOSTS_A_CORE = 3_500           # one web process on one core kept 3,500 hosts online; 4,000 it did not
    LEFT_ALONE = 0.5               # of a core, which tests leave to the real server (ops/deploy/load-test.sh)
    NO_SINGLE_SERVER = 50_000      # above, a straight line from 5,459 hosts, the most that were measured, says nothing
    MEMORY = 2.5 * GB              # PostgreSQL, the jobs and the agents, with room for the file cache
    MEMORY_A_WEB_PROCESS = 0.3 * GB
    MEMORY_A_HOST = 0.15 * GB / 100_000
    MEMORY_MOST = 8 * GB           # more is only file cache; also the most a deploy gives a test by itself
    MEMORY_LEAST = 3 * GB          # and the least
    SERVER_STEP = 4                # GB; servers come in such sizes

    attr_reader :hosts, :cores, :memory, :limit_cores, :limit_memory, :web_processes

    # cores and memory are the server's own. The limits are the test's, of the last deploy.
    def initialize(hosts:, cores:, memory:, limit_cores:, limit_memory:, web_processes:)
      @hosts = hosts
      @cores = cores
      @memory = memory
      @limit_cores = limit_cores
      @limit_memory = limit_memory
      @web_processes = web_processes
    end

    # What is short: of :cores or :settings one at most, and :memory.
    def short = [ short_of_processors, (:memory if memory_of_test > limit_memory) ].compact

    # No server is expected to keep that many hosts active, so nothing is said of cores.
    def beyond_any_server? = hosts > NO_SINGLE_SERVER

    # The cores that answer this many hosts, as a fraction.
    def cores_for_requests = hosts.fdiv(HOSTS_A_CORE)

    # The whole server's.
    def cores_needed = (cores_for_requests + LEFT_ALONE).ceil

    def memory_of_test
      processes = [ cores_for_requests.ceil, cores ].min
      [ MEMORY + (processes * MEMORY_A_WEB_PROCESS) + (hosts * MEMORY_A_HOST), MEMORY_MOST ].min
    end

    # A server whose tests may use that much, in GB: they get half of it.
    def memory_needed = (memory_of_test * 2 / GB / SERVER_STEP).ceil * SERVER_STEP

    # About how many hosts this server keeps online, rounded down.
    def perhaps
      most = ([ limit_cores, web_processes ].min * HOSTS_A_CORE).floor
      step = if most < 1_000 then 100
      elsif most < 11_000 then 1_000
      else 5_000
      end
      most / step * step
    end

    # Whether the owner set the limit (FLEET_LOAD_TEST_CPUS, FLEET_LOAD_TEST_MEMORY_MB). Then it is what is short.
    def cores_set_by_hand? = limit_cores != cores - LEFT_ALONE

    # A deploy gives a test half of the memory, in whole MB.
    def memory_set_by_hand? = (limit_memory - (memory / 2).clamp(MEMORY_LEAST, MEMORY_MOST)).abs >= Limits::MB

    private

    def short_of_processors
      return if beyond_any_server?
      return :cores if cores_for_requests > limit_cores

      :settings if cores_for_requests > web_processes
    end
  end
end
