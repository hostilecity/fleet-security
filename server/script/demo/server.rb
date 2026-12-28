require_relative "fleet_demo"

# What bin/demo's server has besides the application: the demo sign-in and its agents' heartbeats (script/demo/app).
# config/environments/development.rb calls it, so no other environment can.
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

      config.log_level = :warn # the terminal shows how to open the demo, not its statements
      config.autoload_paths += [ APP.join("controllers").to_s, APP.join("jobs").to_s ]
      config.paths["app/views"].unshift(APP.join("views").to_s)
      routes.prepend(&ROUTES) # before the application's own sign-in page
    end
  end
end
