# Who sent a test message or a message again from the dashboard (ALERT-UI #548), for the list of deliveries. Null for what a
# rule sent, and for a test from the command line. The audit log has every one.
class AddSentByOperatorToAlertDeliveries < ActiveRecord::Migration[8.1]
  def change
    add_reference :alert_deliveries, :sent_by_operator, foreign_key: { to_table: :operators }, index: false
  end
end
