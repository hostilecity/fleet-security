# API-FINDINGS (ADR 0041): the index the operator API follows changes by, (changed_tx, id), built CONCURRENTLY (an index a
# stopped build left INVALID is dropped and built again). The build reads the whole findings heap while the container is
# not serving, so above VulnerabilityTriage::Checks::INLINE_BYTES (2 GB) it is left for bin/rails
# vulnerabilities:index_changes, with the server up, as the quick wins' index is (20261202263002). Until then updated_since
# gives the same answers, slowly: it reads every finding each time.
class IndexFindingChanges < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up = say(FindingChanges.build_index!(inline: true), true)

  def down
    execute "DROP INDEX CONCURRENTLY IF EXISTS #{FindingChanges::INDEX}"
  end
end
