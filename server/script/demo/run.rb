# bin/demo's seed: bin/rails runner script/demo/run.rb
require_relative "fleet_demo"

Rails.logger.level = :warn # the development log would take every statement of 60 days
started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
begin
  FleetDemo::Seed.new.call
rescue FleetDemo::Refused => e
  abort e.message
end
puts "\rThe fleet is ready: #{Host.in_fleet.count} hosts, #{VulnerabilityFinding.active.count} open findings, #{VulnerabilityDailyTotal.count} days of history " \
     "(#{(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round} seconds)."
