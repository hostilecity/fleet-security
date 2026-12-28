# The navigation shows a copy of the data's age that each process keeps (DataFreshness.cached). Every example starts with one made here,
# so no page's count of statements depends on which ran first. An example about the line forgets it (DataFreshness.forget).
RSpec.configure do |config|
  config.before { DataFreshness.keep(DataFreshness.new(advisories: [], trackers: [], signals: [])) }
end
