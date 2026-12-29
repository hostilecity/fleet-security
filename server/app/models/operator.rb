# A dashboard operator, keyed by Google account (FR-S.4, DEC-06). Records are created on first sign-in by an
# allowlisted, verified Google email; there is no other way to create one and no password anywhere.
class Operator < ApplicationRecord
  has_many :operator_sessions, dependent: :delete_all
  has_one :second_factor, dependent: :destroy
  has_many :saved_views, dependent: :delete_all # UX-FLEET (#542)

  # What the account menu offers, in its order (UX-DARK #540). A new operator follows their system.
  THEMES = %w[system light dark].freeze

  # Uniqueness is the database's unique index, so OperatorSignIn's create_or_find_by can resolve races.
  validates :google_uid, presence: true
  validates :email, presence: true, length: { maximum: 254 }
  validates :theme, inclusion: { in: THEMES }

  def allowlisted? = OperatorAllowlistEntry.allowed?(email)

  def audit_actor_type = "operator"

  def display_name = name.presence || email
end
