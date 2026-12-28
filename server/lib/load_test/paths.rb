module LoadTest
  # Where a test keeps its things, in the load test's container (FR-S.8). Everything of a test is in DATA, which the
  # supervisor deletes whole. The paths cannot be set, so a wrong setting can never delete or fill another place.
  module Paths
    DATA = "/data/load-test".freeze
    POSTGRES = "#{DATA}/postgresql".freeze
    SOCKETS = "#{DATA}/sockets".freeze       # PostgreSQL's, the only way to it
    PROGRESS = "#{DATA}/hosts-done".freeze   # the fill writes how many hosts it has made
    ANSWER = "#{DATA}/answer-ms".freeze      # the supervisor writes how long the real server's last answer took
    ENDED = "/data/ended.json".freeze        # a finished test's result, until the app has it
    PAGES = "/run/load-test/copy/copy.sock".freeze # the copy's dashboard, for the app (LoadTest::SimulatedPage::SOCKET)
  end
end
