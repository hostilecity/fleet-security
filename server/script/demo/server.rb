require_relative "fleet_demo"
require_relative "receivers"

# What bin/demo's server has besides the application: the demo sign-in, its agents' heartbeats (script/demo/app), the answers to its alerts (Receivers), and the header's "Demo data"
# (config.x.demo). config/environments/development.rb calls it, so no other environment can. It runs at every boot with FLEET_DEMO=1, bin/demo's
# db:drop included, so the check of the databases comes before anything touches one.
module FleetDemo
  module Server
    APP = Pathname(__dir__).join("app")
    ROUTES = lambda do
      constraints(->(request) { HostSeparation.normalize(request.host) == HostSeparation.dashboard_host }) do
        get "sign_in", to: "demo/sign_ins#new", as: :demo_sign_in_page
        post "demo/sign_in", to: "demo/sign_ins#create", as: :demo_sign_in
      end
    end

    module_function

    def add_to(config, routes: Rails.application.routes)
      raise Refused, "the demo never runs in #{Rails.env}" unless Rails.env.development?

      check_databases!(config)
      config.x.demo = true
      config.log_level = :warn # the terminal shows how to open the demo, not its statements
      config.autoload_paths += [ APP.join("controllers").to_s, APP.join("jobs").to_s ]
      config.paths["app/views"].unshift(APP.join("views").to_s)
      config.to_prepare { ::Alerts::Webhook.singleton_class.prepend(Receivers) } # again after a reload, which makes a new module
      config.to_prepare do
        ::Alerts::Email.singleton_class.prepend(MailServer)
        config.x.alerts.smtp = ::Alerts::Email::Settings.new(host: "mail.example.lan", port: 587, tls: "starttls", username: nil, password: nil, from: "fleet@example.lan")
      end
      routes.prepend(&ROUTES) # before the application's own sign-in page
    end

    # The databases as Rails resolves them: config/database.yml with every *_DATABASE_URL on top.
    def check_databases!(config)
      require "active_record/database_configurations" # Active Record itself may not be loaded this early
      configurations = ActiveRecord::DatabaseConfigurations.new(config.database_configuration).configs_for(env_name: "development", include_hidden: true)
      Databases.check!(configurations.to_h { |found| [ found.name, found.configuration_hash ] }, name: ENV["FLEET_DEMO_DATABASE"].to_s, remote: ENV["FLEET_DEMO_REMOTE"] == "1")
    end
  end
end
