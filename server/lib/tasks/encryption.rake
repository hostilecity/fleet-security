# The encryption key against the database it belongs to (FR-6.15, ADR 0049), for ops/compose/fleet.
namespace :encryption do
  desc "Check that FLEET_ENCRYPTION_KEY is the one this database's second factors were made with. NEW_KEY=1 removes them all and takes the present key"
  task check: :environment do
    if ENV["NEW_KEY"] == "1"
      puts "encryption key: taken as the new one. Second factors removed: #{EncryptionKeyCheck.accept_new_key!}"
    else
      puts EncryptionKeyCheck.run! == :new ? "encryption key: the database is new" : "encryption key: it belongs to this database"
    end
  rescue EncryptionKeyCheck::Mismatch
    abort "encryption key: it is not the one that this database's second factors were made with"
  end
end
