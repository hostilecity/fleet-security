require "rails_helper"
require "open3"
require Rails.root.join("script/demo/server").to_s

# The demo's sign-in asks for nothing, so what matters most is where it is not (UX-DEMO #546).
RSpec.describe FleetDemo::Server do
  # The routes and constants of a server booted on its own in an environment, as a list of words.
  def boot(environment, demo: "1")
    script = 'require "./config/environment"; Rails.application.reload_routes_unless_loaded; ' \
             'puts Rails.application.routes.routes.map { |r| "#{r.verb} #{r.path.spec} #{r.defaults[:controller]}" }; puts "FleetDemo loaded" if defined?(FleetDemo); ' \
             'puts "Demo loads" if "Demo::SignInsController".safe_constantize; puts "header: #{Rails.configuration.x.demo == true}, cookie: #{Rails.application.config.session_options[:key]}"'
    urls = demo == "1" ? FleetDemo::Databases.urls("cmdb_demo", env: {}) : { "DATABASE_URL" => nil }
    env = { "RAILS_ENV" => environment, "FLEET_DEMO" => demo, "FLEET_DEMO_DATABASE" => "cmdb_demo", "SECRET_KEY_BASE_DUMMY" => "1", "TEST_ENV_NUMBER" => nil, "PGHOST" => nil, **urls }
    output, status = Open3.capture2e(env, RbConfig.ruby, "-e", script, chdir: Rails.root.to_s)
    raise output unless status.success?

    output
  end

  it "does not exist in production, even when it is asked for" do
    output = boot("production")
    expect(output).to match(%r{GET /sign_in\S* sessions$}) # the real one, so the routes were read
    expect(output).to include("header: false, cookie: _fleet_cmdb_session")
    expect(output).not_to match(/demo/i)
  end

  it "exists in development only when bin/demo asks for it" do
    expect(boot("development")).to include("POST /demo/sign_in(.:format) demo/sign_ins", "GET /sign_in(.:format) demo/sign_ins", "Demo loads",
                                           "header: true, cookie: _fleet_demo_session")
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
      Rails.application.reload_routes_unless_loaded # or the first request would load them over what is drawn here
      routes = Rails.application.routes
      routes.disable_clear_and_finalize = true
      routes.draw { scope(path: "in-demo") { instance_exec(&FleetDemo::Server::ROUTES) } }
      Demo::SignInsController.prepend_view_path(described_class::APP.join("views"))
    end

    after do
      Rails.application.routes.disable_clear_and_finalize = false
      Rails.application.reload_routes!
      # Ruby still lists a removed class under its parent until it is collected, and dashboard_access_spec.rb rightly refuses a controller that lets
      # anyone in. This one is gone with its routes, so it is marked as no controller to route to.
      Demo::SignInsController.abstract!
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

    it "answers its own receivers in place of the network, and sends nothing anywhere else" do
      webhook = Alerts::Webhook.clone
      webhook.singleton_class.prepend(FleetDemo::Receivers)
      stub_const("FleetDemo::Receivers::SECONDS", 0)
      expect(Net::HTTP).not_to receive(:new)
      send = ->(url) { webhook.post(url:, secret: "s", uid: "1", kind: "test", body: "{}") }
      expect(send.("https://chat.example.lan/hooks/fleet")).to be_delivered
      expect(send.("https://hooks.example.com/fleet")).to have_attributes(code: nil, error: "the demo sends nothing outside this machine")
    end

    it "says on every page that the data is a demo's, and only there", type: :request do
      FleetDemo::Operators.create!
      post "/in-demo/demo/sign_in"
      get "/risk"
      expect(response.body).not_to include("Demo data")
      Rails.configuration.x.demo = true
      [ "/risk", "/settings", "/in-demo/sign_in" ].each do |path|
        get path
        follow_redirect! while response.redirect?
        expect(Nokogiri::HTML(response.body).css("header .demo-data").text).to eq("Demo data"), path
      end
    ensure
      Rails.configuration.x.demo = false
    end

    it "keeps the hosts that are meant to be online so, one of them barely" do
      online, flaky, silent, recovering = %w[bastion-01 warehouse-01 warehouse-02 staging-db-01].map do |name|
        create(:host, :active, hostname: "#{name}.example.lan").tap { |host| AgentCredential.issue!(host:) }
      end
      now = Time.current
      Demo::HeartbeatsJob.perform_now(now:)
      expect([ online, flaky, silent, recovering ].map { |host| host.reload.liveness_status }).to eq([ "online", "online", nil, "online" ])
      expect(recovering).to be_recovering

      HostLiveness.where(host_id: [ online.id, flaky.id ]).update_all(last_seen_at: now - 11.minutes)
      Demo::HeartbeatsJob.perform_now(now:)
      expect(online.reload.last_seen_at).to be > now - 1.minute
      expect(flaky.reload.last_seen_at).to be < now - 10.minutes
      HostLiveness.where(host_id: flaky.id).update_all(last_seen_at: now - 13.minutes)
      Demo::HeartbeatsJob.perform_now(now:)
      expect(flaky.reload.last_seen_at).to be > now - 1.minute
    end

    it "keeps a claimed task claimed, and leaves a waiting one" do
      host = task_host(hostname: "bastion-01.example.lan")
      AgentCredential.issue!(host:)
      task = create_task(host)
      Demo::HeartbeatsJob.perform_now
      expect(task.reload.state).to eq("queued")
      Host.transaction { AgentTasks.poll!(host: Host.lock.find(host.id)) }
      task.reload.renew_lease!(lease_expires_at: 1.minute.from_now)
      Demo::HeartbeatsJob.perform_now
      expect(task.reload).to have_attributes(state: "claimed", lease_expires_at: be > 4.minutes.from_now)
    end
  end
end
