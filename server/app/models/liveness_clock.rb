# When liveness was last evaluated (one row), and the hold on offline alerts after the server was away (FR-6.5, ADR 0042).
#
# A host counts as offline by how long ago the server heard from it. While the server is down it hears from nobody, so its
# first evaluation after a long outage can turn the whole fleet Offline before a single agent has had its turn to report.
# The statuses are right by their definition and stay as they are, but the alert would be about the server, not the hosts.
# So after a gap longer than AWAY between two evaluations (or than the stale threshold, when that is shorter), hosts that
# turn Offline are not told for as long as the stale threshold, at most HOLD_MAX: the silence that makes a host offline, this
# time with the server listening. (The threshold can be days; an agent needs minutes to come back.) Those still Offline then are told (Liveness.tell_held!). None is lost, only later.
#
# It measures the jobs' own gap: it does not see an outage of the web server or the network while jobs run.
class LivenessClock < ApplicationRecord
  self.table_name = "liveness_clock"

  AWAY = 5.minutes
  HOLD_MAX = 1.hour

  # Notes this evaluation and starts or extends the hold when the last one is too long ago. Returns the row. One small
  # update a minute, under the evaluation's lock.
  def self.tick!(now, stale:)
    clock = find_by(id: 1) || new(id: 1, last_run_at: now)
    clock.assign_attributes(held_since: clock.held_since || now, held_until: now + [ stale, HOLD_MAX ].min) if now - clock.last_run_at > [ AWAY, stale ].min
    clock.last_run_at = now
    clock.save!
    clock
  end

  def holding?(now) = held_until.present? && now < held_until

  def release! = update!(held_since: nil, held_until: nil)
end
