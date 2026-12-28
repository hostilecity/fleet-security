# The demo server (UX-DEMO #546, FR-6.3): a database of its own with a believable fleet of 40 hosts and 60 days of history, made by the
# application's own recorders, imports, matching, evaluation and daily jobs, and a server on it with a sign-in of its own.
#
#   bin/demo          docs/operations/demo.md
#
# Development tooling: the application never loads it, the image leaves it out (.dockerignore), and everything here refuses to run in
# production or on a database that is not a demo's (FleetDemo.guard!). It is not a load test: for many hosts see bin/simulate-fleet,
# bin/benchmark, and the load test in docs/decisions (#534).
require_relative "databases"

module FleetDemo
  # Every demo database's name holds this word (bin/demo names them); nothing is written to another.
  DATABASE_WORD = /(\A|_)demo(_|\z)/
  DATA = Pathname(__dir__).join("data")
  # The oldest day of the demo, in days ago: the first hosts are enrolled then, so 60 whole days have totals.
  DAYS = 64

  # What bin/demo keeps on disk, a folder for each demo: its releases and their public key, and the second factor's key.
  DIRECTORY = Rails.root.join("tmp/demo", ENV.fetch("FLEET_DEMO_DATABASE", "cmdb_demo"))

  module_function

  # Raises unless this is a development server on a demo database. The test suite's own database counts as one.
  def guard!(env: Rails.env, database: ApplicationRecord.connection.current_database)
    raise Refused, "the demo never runs in #{env}" unless env.to_s.in?(%w[development test])
    raise Refused, "#{database} is not a demo database: start the demo with bin/demo" unless env.to_s == "test" || database.match?(DATABASE_WORD)
  end
end

require_relative "operators"
require_relative "clock"
require_relative "jobs"
require_relative "packages"
require_relative "advisories"
require_relative "facts"
require_relative "machine"
require_relative "release"
require_relative "agent"
require_relative "operations"
require_relative "seed"
