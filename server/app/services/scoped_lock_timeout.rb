# A lock_timeout for one block only (#296). The block runs in a transaction of its own, or in a savepoint when the
# connection is already in one, with SET LOCAL lock_timeout. PostgreSQL keeps a SET LOCAL made in a savepoint after
# the savepoint is released, to the end of the whole transaction, so without the reset here everything after the block
# in the caller's transaction waited at most that long for any lock too: the rest of a migration after
# VulnerabilityTriage::Checks, and in a spec the rest of the example. A spec that then needed a lock autovacuum held
# gave up before PostgreSQL cancels autovacuum for a waiter (deadlock_timeout, 1 s): host_spec's TRUNCATE hosts
# CASCADE failed on CI exactly 500 ms after it started, LiveRefresh's timeout from the host the example created.
# Outside a transaction, as LiveRefresh and partition maintenance run in production, nothing is added.
#
# setting: "statement_timeout" bounds each statement of the block instead, the same way (FleetMetrics, #580).
module ScopedLockTimeout
  module_function

  SETTINGS = %w[lock_timeout statement_timeout].freeze

  # timeout: a PostgreSQL interval, such as "500ms". Returns the block's value; a LockWaitTimeout (or, for a
  # statement_timeout, a QueryCanceled) raised in the block rolls the savepoint back, and the setting with it.
  def within(connection, timeout, setting: "lock_timeout")
    raise ArgumentError, "unknown setting #{setting.inspect}" unless SETTINGS.include?(setting)

    outer = connection.select_value("SELECT pg_catalog.current_setting('#{setting}')") if connection.transaction_open?
    result = connection.transaction(requires_new: true) do
      connection.execute("SET LOCAL #{setting} = #{connection.quote(timeout)}")
      yield connection
    end
    connection.execute("SELECT pg_catalog.set_config('#{setting}', #{connection.quote(outer)}, true)") if outer
    result
  end
end
