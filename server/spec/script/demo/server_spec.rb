require "rails_helper"
require "open3"
require Rails.root.join("script/demo/server").to_s

# The demo's sign-in asks for nothing, so what matters most is where it is not (UX-DEMO #546).
RSpec.describe FleetDemo::Server do
  # The routes and constants of a server booted on its own in an environment, as a list of words.
  def boot(environment, demo: "1")
    script = 'require "./config/environment"; Rails.application.reload_routes_unless_loaded; ' \
             'puts Rails.application.routes.routes.map { |r| "#{r.verb} #{r.path.spec} #{r.defaults[:controller]}" }; puts "FleetDemo loaded" if defined?(FleetDemo); ' \
             'puts "Demo loads" if "Demo::SignInsController".safe_constantize'
    env = { "RAILS_ENV" => environment, "FLEET_DEMO" => demo, "SECRET_KEY_BASE_DUMMY" => "1", "DATABASE_URL" => nil, "TEST_ENV_NUMBER" => nil }
    output, status = Open3.capture2e(env, RbConfig.ruby, "-e", script, chdir: Rails.root.to_s)
    raise output unless status.success?

    output
  end

  it "does not exist in production, even when it is asked for" do
    output = boot("production")
    expect(output).to match(%r{GET /sign_in\S* sessions$}) # the real one, so the routes were read
    expect(output).not_to match(/demo/i)
  end

  it "exists in development only when bin/demo asks for it" do
    expect(boot("development")).to include("POST /demo/sign_in(.:format) demo/sign_ins", "GET /sign_in(.:format) demo/sign_ins", "Demo loads")
    expect(boot("development", demo: "")).not_to match(/demo/i)
  end

  it "refuses to be added to another environment" do
    expect { described_class.add_to(Rails.application.config) }.to raise_error(FleetDemo::Refused, /never runs in test/)
  end

  it "stays out of the production image" do
    expect(Rails.root.join(".dockerignore").readlines(chomp: true)).to include("/script/demo/", "/bin/demo")
  end

  describe "in a demo" do
    before do
      Dir[described_class::APP.join("{controllers,jobs}/demo/*.rb")].each { |file| load file }
      routes = Rails.application.routes
      routes.disable_clear_and_finalize = true
      routes.draw { scope(path: "in-demo") { instance_exec(&FleetDemo::Server::ROUTES) } }
      Demo::SignInsController.prepend_view_path(described_class::APP.join("views"))
    end

    after do
      Rails.application.routes.disable_clear_and_finalize = false
      Rails.application.reload_routes!
      Object.send(:remove_const, :Demo)
    end

    it "signs in as the demo's operator with one press", type: :request do
      FleetDemo::Operators.create!
      get "/in-demo/sign_in"
      expect(response.body).to include("Open the demo", "Nothing here is real")
      post "/in-demo/demo/sign_in"
      expect(response).to redirect_to("/")
      get "/"
      expect(response.body).to include("Sam Rivera")
    end

    it "keeps the hosts that are meant to be online so" do
      hosts = %w[bastion-01 warehouse-01 warehouse-02 staging-db-01].map do |name|
        host = create(:host, :active, hostname: "#{name}.example.lan")
        AgentCredential.issue!(host:)
        host
      end
      Demo::HeartbeatsJob.perform_now(now: Time.current.change(min: 5))
      expect(hosts.map { |host| host.reload.liveness_status }).to eq([ "online", nil, nil, "online" ])
      expect(hosts.last).to be_recovering
      Demo::HeartbeatsJob.perform_now(now: Time.current.change(min: 12))
      expect(hosts[1].reload.liveness_status).to eq("online")
    end
  end
end
