# Following changes to findings (API-FINDINGS #553, ADR 0041, FR-6.7): a position in the order in which findings change, from
# which a reader sees every later change once and none twice.
#
# Why not updated_at. It is the time a transaction started writing, not when it committed. A reader that asks for
# "everything after 10:00:05" at 10:00:06 never sees a finding stamped 10:00:04 whose transaction commits at 10:00:07.
#
# The rule. changed_tx is the id of the transaction that last changed the finding (the trigger vulnerability_findings_changed).
# Transaction ids are given in order, and a snapshot's xmin is the oldest one still running, so:
# - every change by a transaction below xmin is finished, and visible to that snapshot if it committed;
# - every change the snapshot cannot see yet has an id at or above xmin.
# A read therefore returns the findings with since <= changed_tx < xmin, and xmin is where the next one starts. A change
# that commits late is above it, and is in the next read. One that is read is below it, and is in no later read, unless the
# finding changes again.
#
# A deleted finding (retention deletes resolved ones) leaves a row in finding_deletions with the same stamp, so a deletion is
# read in its place among the changes. Those rows are kept FindingDeletion::KEPT; a position older than FOLLOWED_FOR is refused.
#
# What it costs: a long transaction anywhere in the PostgreSQL server that has written something holds xmin back, so later
# changes wait for it. They are late, never lost, and the answer says that some wait (WAITING_SQL). A backup (pg_dump) writes nothing and holds nothing back.
#
# epoch. Transaction ids belong to one history of one database. A dump restored elsewhere, a database dropped and restored,
# and a point-in-time recovery each start another, in which a position from before means nothing. The epoch names the
# history (the cluster, its timeline and the database), so such a position is refused and the client starts again. A
# virtual machine rolled back to a snapshot keeps the epoch: a position it has not reached yet is refused too, but once it
# has passed it cannot be told apart (docs/operations/backup-and-restore.md says to have clients start again).
module FindingChanges
  INDEX = "index_vulnerability_findings_on_changed_tx_and_id".freeze
  INDEX_ON = "vulnerability_findings (changed_tx, id)".freeze
  # The position this statement's snapshot reads up to, and the epoch it belongs to.
  POSITION_SQL = "pg_snapshot_xmin(pg_current_snapshot())::text::bigint".freeze
  EPOCH_SQL = "(SELECT concat_ws('.', s.system_identifier, c.timeline_id, d.oid) FROM pg_control_system() s, pg_control_checkpoint() c, pg_database d " \
              "WHERE d.datname = current_database())".freeze
  # Whether changes that have committed are held back from a read at this position, by an older transaction still running.
  # Below the snapshot's xmax: rows restored from another cluster can carry ids this one has not reached.
  WAITING_SQL = "changed_tx >= #{POSITION_SQL} AND changed_tx < pg_snapshot_xmax(pg_current_snapshot())::text::bigint".freeze
  # Whether the index is there and valid.
  INDEX_READY_SQL = "EXISTS (SELECT 1 FROM pg_index i WHERE i.indexrelid = to_regclass('#{INDEX}') AND i.indisvalid)".freeze
  # How long a position can be followed from: a day less than the deletions are kept, for a deletion that a long
  # transaction held back, and for the clocks of the server's processes.
  FOLLOWED_FOR = FindingDeletion::KEPT - 1.day

  module_function

  # The epoch as answers carry it: a digest, so nothing about the database server is told.
  def epoch_digest(epoch) = OpenSSL::Digest::SHA256.hexdigest(epoch.to_s).first(12)

  def index_ready? = ApplicationRecord.connection.select_value("SELECT #{INDEX_READY_SQL}")

  # Builds the index unless it is there and valid, dropping one a stopped build left INVALID. inline (a migration at
  # container start): only on a findings heap of at most VulnerabilityTriage::Checks::INLINE_BYTES. Returns what it did.
  def build_index!(inline: false)
    connection = ApplicationRecord.connection
    return "#{INDEX}: already built" if index_ready?

    bytes = connection.select_value("SELECT pg_relation_size('vulnerability_findings'::regclass)").to_i
    if inline && bytes > VulnerabilityTriage::Checks::INLINE_BYTES
      return "#{INDEX}: not built (#{bytes / 1.megabyte} MB of findings): run bin/rails vulnerabilities:index_changes with the server up; " \
             "until then the operator API's updated_since reads every finding each time"
    end

    connection.execute("DROP INDEX CONCURRENTLY IF EXISTS #{INDEX}") # only INVALID here: a valid one returned above
    connection.execute("CREATE INDEX CONCURRENTLY #{INDEX} ON #{INDEX_ON}")
    "#{INDEX}: built"
  end
end
