# Load tests in specs (FR-S.8): what the load test's container says, and a server on which a test can start.
module LoadTestHelpers
  def load_test_report(**overrides)
    { state: "ready", instance: "0123456789ab", boot: "00000000000000aa", cores: 4, memory_bytes: 16.gigabytes, memory_free_bytes: 9.gigabytes, disk_bytes: 100.gigabytes, disk_free_bytes: 64.gigabytes,
      deploy_cores: 4, deploy_memory_bytes: 16.gigabytes, limit_cores: 3.5, limit_bytes: 8.gigabytes }.merge(overrides)
  end

  def load_testing_on = allow(Rails.configuration.x.load_test).to receive(:on).and_return(true)

  def load_test_operator = Operator.find_or_create_by!(google_uid: "load-test") { |o| o.email = "load@example.com"; o.name = "Example Operator" }

  # A requested test; attributes say more.
  def load_test_run(**attributes)
    LoadTestRun.create!(hosts: 300, data: "realistic", minutes: 60, started_by: load_test_operator, **attributes)
  end

  # One check-in of the container for this run.
  def exchange(run = nil, **report)
    figures = run ? { run: run.id, hosts_done: 10, disk_used_bytes: 1.gigabyte, state: "setting_up" } : {}
    LoadTest::Exchange.call(JSON.parse(load_test_report(**figures, **report).to_json))
  end
end
RSpec.configure { |config| config.include LoadTestHelpers }
