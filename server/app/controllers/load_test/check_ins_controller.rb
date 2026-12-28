module LoadTest
  # POST /load-test/check-in (FR-S.8, ADR 0039): the load test's container says how it is and hears what to do. It exists
  # only on the app's Unix socket (HostSeparation, config/routes.rb), which only that container can open, so there is no
  # token. Puma refuses more than 16 KB before reading it (config/puma.rb). One at a time in each web process, so the
  # container can never hold more than one of the real server's threads.
  class CheckInsController < ActionController::API
    GATE = Mutex.new

    def create
      return head(:service_unavailable) unless GATE.try_lock

      begin
        report = CheckInReport.parse(request.raw_post) or return head(:unprocessable_content)
        LoadTestCheckIn.record!(report)
        render json: { command: "wait", server: RealServer.settings } # nothing can be started yet (LT-FILL)
      ensure
        GATE.unlock
      end
    end
  end
end
