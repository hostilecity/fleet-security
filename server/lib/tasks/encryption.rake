# The encryption key against the database it belongs to (FR-6.15, ADR 0049), for ops/compose/fleet, which reads these lines.
namespace :encryption do
  desc "Check that FLEET_ENCRYPTION_KEY is the one this database's second factors were made with. For a key lost for good: NEW_KEY=ask says what a new one costs, NEW_KEY=1 removes every second factor and takes the present key"
  task check: :environment do
    outcome = { nil => :run!, "ask" => :cost_of_new_key, "1" => :accept_new_key! }.fetch(ENV["NEW_KEY"].presence) { abort "NEW_KEY must be ask or 1" }
    found = EncryptionKeyCheck.public_send(outcome)
    cost = outcome == :accept_new_key! ? "taken as the new one. Second factors removed" : "not this database's. Second factors it cannot read"
    puts "encryption key: #{{ new: 'the database is new', ok: 'it belongs to this database' }.fetch(found) { "#{cost}: #{found}" }}"
  rescue EncryptionKeyCheck::Mismatch
    abort "encryption key: it is not the one that this database's second factors were made with"
  end
end
