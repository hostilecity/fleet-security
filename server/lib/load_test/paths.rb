module LoadTest
  # Where a test keeps its things, in the load test's container (FR-S.8). Everything of a test is in DATA, which the
  # supervisor deletes whole. The paths cannot be set, so a wrong setting can never delete or fill another place.
  module Paths
    DATA = "/data/load-test".freeze
    POSTGRES = "#{DATA}/postgresql".freeze
    SOCKETS = "#{DATA}/sockets".freeze       # PostgreSQL's, the only way to it
    PROGRESS = "#{DATA}/progress.json".freeze # the fill writes how far it is (SetupProgress)
    SAID = "#{DATA}/said".freeze             # it is there once the log has the line on the set-up
    ANSWER = "#{DATA}/answer-ms".freeze      # the supervisor writes how long the real server's last answer took, and its slowest
    BODIES = "#{DATA}/agents.json".freeze    # what the simulated agents send, written by the fill
    NUMBERS = "#{DATA}/numbers.json".freeze  # and what came of it in the last minute
    PROCESSOR_LIMIT = "/sys/fs/cgroup/cpu.max".freeze # of the container, as the kernel has it
    CERTIFICATE = "#{DATA}/certificate.pem".freeze # of the copy's agent API, made for each test, with its key
    KEY = "#{DATA}/key.pem".freeze
    ENDED = "/data/ended.json".freeze        # a finished test's result, until the app has it
    PAGES = "/run/load-test/copy/copy.sock".freeze # the copy's dashboard, for the app (LoadTest::SimulatedPage::SOCKET)
  end
end
