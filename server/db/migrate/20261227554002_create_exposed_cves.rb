# CVE-SEARCH (#554, FR-6.4): the CVEs with the most affected hosts, for the list on the CVE search page, counted every few
# minutes (ExposedCves) because counting them reads every open finding. Small, and rebuilt whole.
class CreateExposedCves < ActiveRecord::Migration[8.1]
  def change
    create_table :exposed_cves, primary_key: :cve_id, id: { type: :string, limit: 32 } do |t|
      t.boolean :known_exploited, null: false
      t.integer :hosts, null: false
      t.integer :fix_hosts, null: false
      t.integer :reboot_hosts, null: false
      t.integer :kernel_hosts, null: false
      t.integer :ignorable_hosts, null: false
    end
  end
end
