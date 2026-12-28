# Exceptions to CIS-aligned rules (CIS-EXCEPTIONS #550, ADR 0044): the longest one may last, in days, counted from the day it
# is made. Environment files may set it first; tests do. A malformed value stops the server from starting. The most it may
# be, 1,095 days, is a check of the table too.
Rails.application.configure do
  exceptions = config.x.cis_exceptions
  exceptions.max_days ||= begin
    value = ENV["FLEET_CIS_EXCEPTION_MAX_DAYS"].presence || "365"
    number = Integer(value, 10, exception: false)
    raise "FLEET_CIS_EXCEPTION_MAX_DAYS must be a whole number of days from 1 to 1095 (got #{value.inspect})" unless number&.between?(1, 1_095)

    number
  end
end
