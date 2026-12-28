module CisExceptions
  # Recounts the excepted failures of the hosts an exception covers or covered, after it was made, suspended or ended
  # (CIS-EXCEPTIONS #550, ADR 0044). The database queues the exception in the transaction that changes it
  # (cis_exceptions_changed), and CisExceptionRecountJob works through the queue, so a tag on the whole fleet never holds its
  # summary rows in one transaction. The failures that an ended or suspended one no longer covers raise their alerts here too. A host whose own results, tags or state change is recounted at that commit instead.
  module Recount
    BATCH_SIZE = 1_000
    LOCK = "SELECT pg_advisory_xact_lock(hashtext('cis_exceptions:recount'))".freeze
    # How long the exclusive lock may wait: every commit that recounts a host waits behind it meanwhile.
    LOCK_TIMEOUT = "5s".freeze
    # The hosts the exceptions were last counted on, and those with a failure they may cover now.
    HOSTS = <<~SQL.squish.freeze
      SELECT x.host_id FROM cis_exception_hosts x WHERE x.cis_exception_id IN (:ids)
      UNION
      SELECT h.id FROM cis_exceptions e
        JOIN cis_results r ON r.cis_rule_id = e.cis_rule_id AND r.result = 'fail'
        JOIN hosts h ON h.id = r.host_id AND (h.id = e.host_id OR h.tags @> ARRAY[e.tag])
       WHERE e.id IN (:ids) AND e.ended_at IS NULL AND e.suspended_at IS NULL
      ORDER BY 1
    SQL

    module_function

    # Enqueues the job once the transaction in progress has committed.
    def later = ActiveRecord.after_all_transactions_commit { CisExceptionRecountJob.perform_later }

    def queued? = connection.select_value("SELECT EXISTS (SELECT 1 FROM cis_exception_recounts)")

    # Recounts the hosts of every queued exception, each host once, until the queue is empty, and returns how many hosts. An
    # exception leaves the queue only once all of them are done, so a run that stops is done again from the start, which writes
    # nothing twice; and only if it was not queued again meanwhile.
    def drain!
      hosts = 0
      while (queue = queued).any?
        ids = host_ids(queue.map(&:first))
        Alerts::CisFailures.tell_uncovered!(queue.map(&:first))
        ids.each_slice(BATCH_SIZE) { |slice| execute("SELECT host_compliance_summaries_exceptions(ARRAY[?]::bigint[])", slice) }
        queue.each { |id, queued_at| execute("DELETE FROM cis_exception_recounts WHERE cis_exception_id = ? AND queued_at = ?::timestamp", id, queued_at) }
        hosts += ids.size
      end
      hosts
    end

    # The exceptions' hosts, read after every recount that could not see them has committed: each holds the lock shared to
    # the end of its transaction (host_compliance_summaries_exceptions), and a later one sees the exceptions.
    def host_ids(ids)
      ScopedLockTimeout.within(connection, LOCK_TIMEOUT) { |locked| locked.execute(LOCK) }
      connection.select_values(ApplicationRecord.sanitize_sql_array([ HOSTS, { ids: } ])).map(&:to_i)
    end

    # [[exception id, time]], the time as text, so no digit is lost on the way back.
    def queued = connection.select_rows("SELECT cis_exception_id, queued_at::text FROM cis_exception_recounts")
    def execute(sql, *values) = connection.execute(ApplicationRecord.sanitize_sql_array([ sql, *values ]))
    def connection = ApplicationRecord.connection

    private_class_method :host_ids, :queued, :execute, :connection
  end
end
