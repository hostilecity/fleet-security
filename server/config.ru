# This file is used by Rack-based servers to start the application.

require_relative "config/environment"

if ENV["LOAD_TEST_COPY"] == "1"
  # A load test's own copy of the server, in its container (FR-S.8): the dashboard read-only, on a Unix socket, and the agent
  # API on the loopback (HostSeparation serves nothing else there but the usual pages, which nobody can sign in to).
  require_relative "lib/load_test/read_only"
  LoadTest::ReadOnly.install
  map(LoadTest::SimulatedPage::ROOT) { run LoadTest::ReadOnly.new(Rails.application) }
  map("/") { run Rails.application }
else
  run Rails.application
end
Rails.application.load_server
