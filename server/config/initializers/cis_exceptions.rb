# Exceptions to CIS-aligned rules (CIS-EXCEPTIONS #550, ADR 0044): the longest one may last, in days, counted from the day it
# is made. 365 is the most (owner decision 2026-12-27), which a check of the table holds too; the setting can only lower it.
# Environment files may set it first; tests do. A malformed value stops the server from starting.
Rails.application.configure do
  exceptions = config.x.cis_exceptions
  exceptions.max_days ||= begin
    value = ENV["FLEET_CIS_EXCEPTION_MAX_DAYS"].presence || "365"
    number = Integer(value, 10, exception: false)
    raise "FLEET_CIS_EXCEPTION_MAX_DAYS must be a whole number of days from 1 to 365 (got #{value.inspect})" unless number&.between?(1, 365)

    number
  end
end
