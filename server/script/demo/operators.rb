module FleetDemo
  # The people of the demo. They are made directly, as no Google account can sign in to it (FR-S.4 allows no other way on a real server).
  module Operators
    LIST = { lead: [ "Sam Rivera", "sam.rivera@example.com" ], platform: [ "Priya Nair", "priya.nair@example.com" ],
             office: [ "Jonas Weber", "jonas.weber@example.com" ] }.freeze

    module_function

    # { lead: Operator, ... }, allowlisted (audited, as from the command line).
    def create!
      FleetDemo.guard!
      LIST.to_h do |key, (name, email)|
        OperatorAllowlistEntry.allow!(email, actor: Audit::SYSTEM)
        [ key, Operator.create!(google_uid: "demo-#{key}", name:, email:) ]
      end
    end

    # The one the demo sign-in signs in.
    def lead = Operator.find_by!(google_uid: "demo-lead")

    # A second factor for the lead, so a visitor can create a task: bin/demo prints its key, a new one for each demo.
    # Returns the key.
    def enrol_second_factor!(now: Time.current)
      FleetDemo.guard!
      SecondFactor.transaction do
        factor = SecondFactor.create!(operator: lead, secret: SecondFactors::Totp.generate_secret, enrolled_at: now)
        SecondFactors::RecoveryCodes.issue!(factor, now:)
        factor.secret
      end
    end
  end
end
