module FleetDemo
  # Answers the demo's alerts in place of the network (UX-DEMO #546): its receivers do not exist, and nothing leaves the machine. Prepended to
  # Alerts::Webhook by FleetDemo::Server, so "Send test", "Send again" and the retries work as on a real server.
  module Receivers
    HOSTS = /\.example\.lan\z/
    SECONDS = 0.3

    def post(url:, **)
      return ::Alerts::Webhook::Result.new(code: nil, error: "the demo sends nothing outside this machine", unreachable: false) unless parse(url).hostname.match?(HOSTS)

      sleep SECONDS
      ::Alerts::Webhook::Result.new(code: 200, error: nil, unreachable: false)
    end
  end

  # Likewise in place of the mail server (ALERT-CHANNELS #549): no email leaves the machine.
  module MailServer
    def post(**)
      sleep Receivers::SECONDS
      ::Alerts::Webhook::Result.new(code: 250, error: nil, unreachable: false)
    end
  end
end
