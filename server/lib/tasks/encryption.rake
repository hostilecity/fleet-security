# The encryption key against the database it belongs to (FR-6.15, ADR 0049), for ops/compose/fleet, which reads these lines.
namespace :encryption do
  desc "Check that FLEET_ENCRYPTION_KEY is the one this database's second factors were made with. For a key lost for good: NEW_KEY=ask says what a new one costs, NEW_KEY=1 removes every second factor and takes the present key"
  task check: :environment do
    outcome = { nil => :run!, "ask" => :cost_of_new_key, "1" => :accept_new_key! }.fetch(ENV["NEW_KEY"].presence) { abort "NEW_KEY must be ask or 1" }
    found = EncryptionKeyCheck.public_send(outcome)
    answer = case found
    when :new then "the database is new"
    when :ok then "it belongs to this database"
    when Array then "not the right one. Second factors: %d, secrets it reads: %d, secrets it cannot read: %d" % found
    else "taken as the new one. Second factors removed: #{found}"
    end
    puts "encryption key: #{answer}"
  rescue EncryptionKeyCheck::Mismatch => e
    abort "encryption key: #{e.message}"
  end
end
