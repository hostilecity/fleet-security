require "rails_helper"
require "open3"
require Rails.root.join("script/demo/databases").to_s

# bin/demo drops its databases to make them afresh, so it must never take another one, nor another server, for its own (review of #612).
RSpec.describe FleetDemo::Databases do
  def urls(given, name: "cmdb_demo", env: {}, **) = described_class.urls(name, given:, env:, **)

  it "names four demo databases on the developer's server" do
    expect(urls("postgresql://dev:pw@localhost:5433/cmdb_development?sslmode=disable")).to eq(
      "DATABASE_URL" => "postgresql://dev:pw@localhost:5433/cmdb_demo?sslmode=disable", "CACHE_DATABASE_URL" => "postgresql://dev:pw@localhost:5433/cmdb_demo_cache?sslmode=disable",
      "QUEUE_DATABASE_URL" => "postgresql://dev:pw@localhost:5433/cmdb_demo_queue?sslmode=disable", "CABLE_DATABASE_URL" => "postgresql://dev:pw@localhost:5433/cmdb_demo_cable?sslmode=disable"
    )
    expect(urls(nil).fetch("DATABASE_URL")).to eq("postgresql:///cmdb_demo")
  end

  it "refuses an address that names a database or a service after its ?" do
    %w[database=x dbname=x sslmode=disable&database=x service=x servicefile=x %64atabase=x].each do |query|
      expect { urls("postgresql:///cmdb_development?#{query}") }.to raise_error(FleetDemo::Refused, /can name another database/), query
    end
    [ "host=h dbname=x", "postgres:x", "mysql://localhost/x", "postgresql://a b/x" ].each { |text| expect { urls(text) }.to raise_error(FleetDemo::Refused), text }
  end

  it "refuses a name without the word demo" do
    [ "cmdb_development", "cmdb_democracy", "demo/../x", "", "Demo" ].each { |name| expect { urls(nil, name:) }.to raise_error(FleetDemo::Refused, /must hold the word demo/), name }
    expect { urls(nil, name: "cmdb_demo_2") }.not_to raise_error
  end

  it "stays on this machine unless told otherwise" do
    [ "postgresql:///x?host=/var/run/postgresql", "postgresql://%2Fvar%2Frun%2Fpostgresql/x", "postgresql://127.0.0.1/x", "postgresql://[::1]:5432/x" ].each { |url| expect { urls(url) }.not_to raise_error, url }
    [ "postgresql://db.example.lan/x", "postgresql:///x?host=db.example.lan", "postgresql://localhost/x?host=192.0.2.5", "postgresql://localhost/x?hostaddr=192.0.2.5",
      "postgresql://localhost.example.lan/x", "postgresql:///x?host=/run,192.0.2.5" ].each do |url|
      expect { urls(url) }.to raise_error(FleetDemo::Refused, /not this machine.*--remote/), url
      expect { urls(url, remote: true) }.not_to raise_error, url
    end
    expect { urls(nil, env: { "PGHOST" => "db.example.lan" }) }.to raise_error(FleetDemo::Refused, /db.example.lan/)
    expect { urls("postgresql://localhost/x", env: { "PGHOSTADDR" => "192.0.2.5" }) }.to raise_error(FleetDemo::Refused, /192.0.2.5/)
    expect { urls(nil, env: { "PGSERVICE" => "production" }, remote: true) }.to raise_error(FleetDemo::Refused, /PGSERVICE/)
  end

  it "says which server it uses, never with its password" do
    expect(described_class.server("postgresql:///x", env: {})).to eq("this machine's PostgreSQL")
    expect(described_class.server("postgresql://dev:pw@db.example.lan/x", env: {})).to eq("PostgreSQL on db.example.lan")
  end

  # What Rails resolved, whatever it came from.
  describe ".check!" do
    let(:configurations) { described_class::SUFFIXES.transform_values { |suffix| { database: "cmdb_demo#{suffix}", adapter: "postgresql" } } }

    def check(configurations, **) = described_class.check!(configurations, name: "cmdb_demo", env: {}, **)

    it "accepts the demo's four databases and nothing else" do
      expect { check(configurations) }.not_to raise_error
      expect { check(configurations.merge("cache" => { database: "cmdb_development_cache" })) }.to raise_error(FleetDemo::Refused, /cmdb_development_cache/)
      expect { check(configurations.merge("direct" => { database: "cmdb_demo" })) }.to raise_error(FleetDemo::Refused)
      expect { check(configurations.merge("queue" => { database: "cmdb_demo_queue", service: "x" })) }.to raise_error(FleetDemo::Refused, /service/)
      expect { check(configurations.merge("queue" => { database: "cmdb_demo_queue", host: "db.example.lan" })) }.to raise_error(FleetDemo::Refused, /not this machine/)
      expect { described_class.check!(configurations, name: "", env: {}) }.to raise_error(FleetDemo::Refused, /not the name of a demo/)
    end
  end

  # The commands themselves, against a real database that is not a demo's.
  describe "before anything is dropped" do
    let(:precious) { "#{ApplicationRecord.connection.current_database}_precious" }
    let(:clean) { { "RAILS_ENV" => nil, "TEST_ENV_NUMBER" => nil, "FLEET_DEMO_DATABASE" => "cmdb_spec_demo", "PGSERVICE" => nil } }
    let(:server) { PG.connect(ApplicationRecord.connection_db_config.configuration_hash.slice(:host, :port, :password).merge({ user: ApplicationRecord.connection_db_config.configuration_hash[:username] }.compact, dbname: "postgres")) }

    before { server.exec("CREATE DATABASE #{precious}") }

    after do
      server.exec("DROP DATABASE IF EXISTS #{precious}")
      server.close
    end

    def oid = server.exec("SELECT oid FROM pg_database WHERE datname = '#{precious}'").getvalue(0, 0)

    it "bin/demo refuses an address whose ? names it" do
      before = oid
      output, status = Open3.capture2e(clean.merge("DATABASE_URL" => "postgresql:///#{precious}?database=#{precious}"), Rails.root.join("bin/demo").to_s, "--seed-only")
      expect(status).not_to be_success
      expect(output).to include("can name another database")
      expect(oid).to eq(before)
    end

    it "db:drop refuses it too, when a setting reaches Rails another way" do
      before = oid
      env = clean.merge("RAILS_ENV" => "development", "FLEET_DEMO" => "1", "SKIP_TEST_DATABASE" => "1", "DATABASE_URL" => "postgresql:///cmdb_spec_demo?database=#{precious}")
      output, status = Open3.capture2e(env, Rails.root.join("bin/rails").to_s, "db:drop")
      expect(status).not_to be_success
      expect(output).to include("the demo uses only cmdb_spec_demo", precious)
      expect(oid).to eq(before)
    end
  end
end
