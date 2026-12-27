# A finding that was deleted (API-FINDINGS #553, ADR 0041): its id, host and package, so a client that follows changes to
# findings is told to drop it (FindingChanges). Retention deletes findings some time after they were resolved. Written only
# by the trigger vulnerability_findings_deleted, whoever deletes, and kept for KEPT, a day longer than a position can be
# followed from (FindingChanges::FOLLOWED_FOR).
class FindingDeletion < ApplicationRecord
  KEPT = 31.days
  BATCH = 5_000

  # Deletes the rows older than KEPT in short batches (RetentionPruneJob). KEPT is fixed, not a setting: a position is
  # refused by the same number, and a setting changed in between would let one through whose deletions are gone.
  def self.prune!(now: Time.current)
    scope = where(deleted_at: ...(now - KEPT))
    total = 0
    loop do
      deleted = where(id: scope.order(:deleted_at).limit(BATCH).select(:id)).delete_all
      total += deleted
      return total if deleted < BATCH
    end
  end
end
