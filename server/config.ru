# This file is used by Rack-based servers to start the application.

require_relative "config/environment"

if ENV["LOAD_TEST_COPY"] == "1"
  # A load test's own copy of the dashboard, in its container (FR-S.8): read-only, and nothing beside it.
  require_relative "lib/load_test/read_only"
  LoadTest::ReadOnly.install
  map(LoadTest::SimulatedPage::ROOT) { run LoadTest::ReadOnly.new(Rails.application) }
else
  run Rails.application
end
Rails.application.load_server
