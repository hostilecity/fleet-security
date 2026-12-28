# How long each process keeps the data freshness shown at the foot of the navigation (DataFreshness.cached). The test environment
# keeps it, so a page's count of statements does not depend on when it runs.
Rails.application.config.x.data_freshness.kept = Rails.env.test? ? 1.day : 1.minute
