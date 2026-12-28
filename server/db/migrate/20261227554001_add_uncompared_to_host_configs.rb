# FR-6.4, #614: which software of each host no advisory is compared with (BaselineEvaluation.stored, FleetCve::BESIDES), so that
# the answer for a CVE that affects no host does not unpack every host's config report to say so.
#
# NULL is not known: a host's report from before this upgrade, until its next one, within 6 hours. A nullable column with no
# default, so no row is rewritten.
class AddUncomparedToHostConfigs < ActiveRecord::Migration[8.1]
  def change
    reversible { |direction| direction.up { execute "SET LOCAL lock_timeout = '3s'" } }
    add_column :host_configs, :uncompared, :string, limit: 32, array: true, if_not_exists: true
  end
end
