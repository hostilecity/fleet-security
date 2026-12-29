require "active_support/testing/time_helpers"

module FleetDemo
  # Moves this process to a time in the past, for Ruby and for the SQL it runs, so the application's own code writes the demo's history.
  #
  # Ruby's clock is Active Support's travel_to. PostgreSQL's now() and clock_timestamp() are functions of a schema of the demo's own, searched
  # before pg_catalog on this connection only: the functions that keep a host's summary read the one, a task's expiry the other. CURRENT_TIMESTAMP cannot be replaced that way, and
  # only the audit log's column default uses it, so audit entries are given their time.
  class Clock
    include ActiveSupport::Testing::TimeHelpers

    SCHEMA = "demo_clock".freeze

    def self.run
      clock = new
      clock.install
      yield clock
    ensure
      clock&.remove
    end

    def install
      connection.execute("CREATE SCHEMA #{SCHEMA}")
      %w[now clock_timestamp].each do |name|
        connection.execute(<<~SQL)
          CREATE FUNCTION #{SCHEMA}.#{name}() RETURNS timestamptz STABLE LANGUAGE sql AS
          $$ SELECT COALESCE(NULLIF(current_setting('#{SCHEMA}.at', true), '')::timestamptz, pg_catalog.#{name}()) $$
        SQL
      end
      connection.execute("SET search_path TO #{SCHEMA}, pg_catalog, public")
      AuditEntry.set_callback(:create, :before, :demo_time)
      AuditEntry.define_method(:demo_time) { self.occurred_at = Time.current }
    end

    def go(time)
      travel_to(time)
      connection.execute("SELECT set_config('#{SCHEMA}.at', #{connection.quote(time.utc.iso8601)}, false)")
    end

    # Back to the real time, still installed.
    def back
      travel_back
      connection.execute("SELECT set_config('#{SCHEMA}.at', '', false)")
    end

    def remove
      travel_back
      AuditEntry.skip_callback(:create, :before, :demo_time)
      connection.execute("SET search_path TO public")
      connection.execute("DROP SCHEMA #{SCHEMA} CASCADE")
    end

    private

    def connection = ApplicationRecord.connection
  end
end
