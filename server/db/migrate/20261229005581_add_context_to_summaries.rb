# ASSET-CONTEXT (#558, FR-6.8, ADR 0026): host_compliance_summaries gains copies of a host's owner (lower-cased),
# environment, criticality and internet exposure, which the lists filter by. NULL is not set.
#
# DDL only, so it is short, as 20261204343001: ACCESS EXCLUSIVE on the summaries, held to commit and given up if not
# granted within 3 s; nullable columns without a default rewrite no row. There is nothing to copy: 20261229005582 adds the
# hosts' own columns, empty, in a transaction of its own, so that no transaction here holds one of the two tables while it
# waits for the other (a page that reads both could then deadlock with it).
class AddContextToSummaries < ActiveRecord::Migration[8.1]
  def up
    execute "SET LOCAL lock_timeout = '3s'"
    change_table :host_compliance_summaries, bulk: true do |t|
      t.text :owner_key
      t.text :environment
      t.text :criticality
      t.boolean :internet_exposed
    end
  end

  def down
    execute "SET LOCAL lock_timeout = '3s'"
    remove_columns :host_compliance_summaries, :owner_key, :environment, :criticality, :internet_exposed
  end
end
