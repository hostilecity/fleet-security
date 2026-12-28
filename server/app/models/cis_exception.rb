# A CIS-aligned rule excepted on one host, or on every host that has a tag, until a day, for a reason (CIS-EXCEPTIONS #550,
# FR-6.6, ADR 0044). It changes no result: a failure it covers still fails, and is counted as excepted beside.
# CisExceptions writes these rows; what one covers is said once, in the database function cis_excepted_failures.
#
# - Current until it ends: by an operator, replaced by a new one, past its last day (UTC), or when its host is retired.
# - Suspended when its rule is edited to a higher severity: it covers nothing from then on, and stays current and due until an
#   operator replaces or ends it, or its last day passes.
# Ended is final and nothing is deleted (cis_exceptions_guard).
class CisException < ApplicationRecord
  # Low to high, as cis_excepted_failures ranks them.
  SEVERITIES = %w[low medium high critical].freeze
  ENDINGS = { "operator" => "ended by an operator", "replaced" => "replaced by a new exception", "expired" => "passed its last day", "retired" => "its host was retired" }.freeze

  belongs_to :cis_rule
  belongs_to :host, optional: true
  belongs_to :created_by, class_name: "Operator", optional: true # nil: from the command line on the server
  belongs_to :ended_by, class_name: "Operator", optional: true

  scope :current, -> { where(ended_at: nil) }
  # Current, not past its last day and not on a retired host: what an operator can still rely on or act on, suspended ones
  # included. The hourly job ends the rest.
  scope :listed, ->(today = Date.current) do
    current.where(expires_on: today..).where("NOT EXISTS (SELECT 1 FROM hosts h WHERE h.id = cis_exceptions.host_id AND h.enrollment_state = 'retired')")
  end
  # In need of an operator: suspended, or ending soon.
  scope :due, ->(today = Date.current) { listed(today).where("suspended_at IS NOT NULL OR expires_on <= ?", today + CisExceptions::EXPIRING_WITHIN) }

  def self.rank(severity) = SEVERITIES.index(severity)

  def current? = ended_at.nil?
  def suspended? = current? && !suspended_at.nil?
  # Past its last day, and CisExceptionExpiryJob has not ended it yet: it already covers nothing.
  def lapsed?(today = Date.current) = current? && expires_on < today
  def in_force?(today = Date.current) = current? && !suspended? && !lapsed?(today)
  def due?(today = Date.current) = !lapsed?(today) && (suspended? || (current? && expires_on <= today + CisExceptions::EXPIRING_WITHIN))

  # Where it applies, in words.
  def target_words = tag ? "hosts tagged #{tag}" : host.name
end
