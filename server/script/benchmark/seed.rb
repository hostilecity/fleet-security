# Seeds a scale dataset for bin/benchmark (see docs/operations/benchmark.md). Development and test databases only. The copying
# is lib/load_test/host_copies.rb, which a load test's fill uses too (FR-S.8).
#
# Every seeded host is named bench-NNNNNNN and tagged "benchmark"; its credential is FleetBenchmark.credential(i). The Debian
# template is host 0; the others are the first host of their distribution. With no share, the seed is exactly what it was
# before UB-SEED.
require Rails.root.join("lib/load_test/host_copies").to_s

module FleetBenchmark
  class Seed < LoadTest::HostCopies
    def initialize(**options) = super(name: "bench", tag: TAG, first: 0, online: true, **options)

    def call
      refuse_production!
      log "seeding #{@o.slice(*DEFAULTS.keys)}"
      phase("template") { template }
      phase("hosts and credentials") { hosts }
      phase("current state") { current_state }
      phase("packages") { packages }
      phase("history") { history }
      phase("results") { results }
      phase("tasks and audit") { tasks_and_audit }
      phase("analyze") { run_sql("ANALYZE") }
      report_sizes
    end

    private

    def refuse_production!
      raise "bin/benchmark seed refuses to run in production" if Rails.env.production?
      # Some phases update rows in bulk; on an empty database they can only touch what the seed wrote (review of #188).
      raise "bin/benchmark seed needs an empty database: reset it first (bin/rails db:schema:load)" if Host.exists? || Task.exists?
    end
  end
end
