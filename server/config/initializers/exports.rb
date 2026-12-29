# Exports (EXPORT-CSV #556, ADR 0047): the most all operators' files together may take in the database, compressed. A file may have
# 512 MB, so that is the least. Environment files may set it first; tests do. A malformed value stops the server from starting.
Rails.application.configure do
  exports = config.x.exports
  exports.storage ||= begin
    value = ENV["FLEET_EXPORT_STORAGE_MB"].presence || "2048"
    number = Integer(value, 10, exception: false)
    raise "FLEET_EXPORT_STORAGE_MB must be a whole number of megabytes from 512 (got #{value.inspect})" unless number && number >= 512

    number.megabytes
  end
end
