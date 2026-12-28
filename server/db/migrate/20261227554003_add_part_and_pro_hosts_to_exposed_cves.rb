# CVE-SEARCH (#554): the hosts where only a part of a CVE has a fix, or where the fix is in Ubuntu Pro alone, counted apart from
# those an update clears. 0 until the job counts again, within the hour.
class AddPartAndProHostsToExposedCves < ActiveRecord::Migration[8.1]
  def change
    change_table :exposed_cves, bulk: true do |t|
      t.integer :part_hosts, null: false, default: 0
      t.integer :pro_hosts, null: false, default: 0
    end
  end
end
