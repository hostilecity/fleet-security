# Load testing (FR-S.8, ADR 0039): whether the deploy turned it on (FLEET_LOAD_TEST, ops/deploy/load-test.sh).
Rails.application.configure do
  config.x.load_test.on = ENV["FLEET_LOAD_TEST"] == "true"
  config.x.load_test.booted_at = Time.current
end
