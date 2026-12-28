# Which message one that was sent again is a copy of (ALERT-UI #548), so that no second copy is made while one waits. Null once
# the first is deleted (Retention).
class AddResentFromToAlertDeliveries < ActiveRecord::Migration[8.1]
  def change
    add_reference :alert_deliveries, :resent_from, foreign_key: { to_table: :alert_deliveries, on_delete: :nullify }, index: { where: "resent_from_id IS NOT NULL" }
  end
end
