# The last check-in of the load test's container (FR-S.8, ADR 0039), the table's only row. The container checks in every 5
# seconds; when nothing came for 30, load testing is not answering.
class LoadTestCheckIn < ApplicationRecord
  ANSWERING_FOR = 30.seconds

  def self.last_one = find_by(id: 1)

  def self.record!(report) = upsert({ id: 1, report:, received_at: Time.current })

  def answering? = received_at > ANSWERING_FOR.ago
end
