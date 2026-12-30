# Alert deliveries (FR-6.5, ADR 0042). Environment files may set these first; tests do. A malformed value stops the
# server from starting, naming the setting.
Rails.application.configure do
  alerts = config.x.alerts

  # http:// destinations, for a receiver on a trusted network without TLS. Messages are signed, not encrypted, so anyone on
  # the way can read host names and findings: off by default.
  unless alerts.key?(:allow_http)
    value = ENV["FLEET_ALERTS_ALLOW_HTTP"].presence || "false"
    raise "FLEET_ALERTS_ALLOW_HTTP must be true or false (got #{value.inspect})" unless %w[true false].include?(value)

    alerts.allow_http = value == "true"
  end

  # A PEM file of certificate authorities to trust besides the system's, for receivers with a certificate of a private one.
  alerts.ca_file = ENV["FLEET_ALERTS_CA_FILE"].presence unless alerts.key?(:ca_file)

  config.after_initialize do
    next if ENV["SECRET_KEY_BASE_DUMMY"] # the Docker build precompiles assets without runtime settings

    # The mail server for alerts by email (ADR 0050), or nil: then there is no email destination. Never logged or shown.
    alerts = Rails.configuration.x.alerts
    alerts.smtp = Alerts::Email::Settings.from_env(ENV) unless alerts.key?(:smtp)

    ca_file = Rails.configuration.x.alerts.ca_file
    raise "FLEET_ALERTS_CA_FILE is not a file this server can read" if ca_file && !File.file?(ca_file)
  end
end
