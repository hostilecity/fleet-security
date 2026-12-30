# This configuration file will be evaluated by Puma. The top-level methods that
# are invoked here are part of Puma's configuration DSL. For more information
# about methods provided by the DSL, see https://puma.io/puma/Puma/DSL.html.
#
# Puma starts a configurable number of processes (workers) and each process
# serves each request in a thread from an internal thread pool.
#
# You can control the number of workers using ENV["WEB_CONCURRENCY"]. The
# default is one process. You can set it to `auto` to automatically start a
# worker for each available processor.
#
# The ideal number of threads per worker depends both on how much time the
# application spends waiting for IO operations and on how much you wish to
# prioritize throughput over latency.
#
# As a rule of thumb, increasing the number of threads will increase how much
# traffic a given process can handle (throughput), but due to CRuby's
# Global VM Lock (GVL) it has diminishing returns and will degrade the
# response time (latency) of the application.
#
# The default is set to 3 threads as it's deemed a decent compromise between
# throughput and latency for the average Rails application.
#
# Any libraries that use a connection pool or another resource pool should
# be configured to provide at least as many connections as the number of
# threads. This includes Active Record's `pool` parameter in `database.yml`.
#
# Puma processes: WEB_CONCURRENCY, read by Puma itself (unset: one process; 1 too, below). Sizing both, and the connection
# budget they need: docs/operations/scaling.md (#198). RAILS_MAX_THREADS must be a whole number from 1 to 64.
require_relative "../lib/sizing/process_sizing"
threads_count = ProcessSizing.web_threads
threads threads_count, threads_count

# Specifies the `port` that Puma will listen on to receive requests; default is 3000.
port ENV.fetch("PORT", 3000)

# HTTPS with the server's own certificate (ADR 0024, lib/tls/server_tls.rb) when FLEET_TLS_CERT_BASE64 and
# FLEET_TLS_KEY_BASE64 are set, on 3443: the port the deployment publishes (as 443), for agents and the tunnel. Fixed,
# so the deploy's port mapping and its HTTPS readiness check always match it (review of #145). The plain port above
# stays inside the container for its health checks. TLS 1.2 and later only.
require_relative "../lib/tls/server_tls"
if (tls = ServerTls.from_env)
  ssl_bind "0.0.0.0", 3443, cert_pem: tls.cert_pem, key_pem: tls.key_pem,
                                       no_tlsv1: true, no_tlsv1_1: true, verify_mode: "none"
end

# Allow puma to be restarted by `bin/rails restart` command.
plugin :tmp_restart

# The largest request body Puma accepts, chunked or not, refused before it reaches Rails: the largest
# release upload (AgentReleasesController::MAX_UPLOAD_BYTES; spec/config/puma_spec.rb keeps them equal).
# Without it, a chunked body of any size is buffered to disk first (review of #74).
http_content_length_limit 67_182_592

# On SIGTERM Puma stops listening, waits for the requests it has, and only then stops the Solid Queue inside it (below),
# which gives its jobs 5 s and puts back those that did not end. Puma waits without a limit by default, so one request that
# never ends would hold that up until Docker kills the container, and the jobs with it: they would be marked failed (#677).
# So a request that is not done after 5 s is ended, and one that cannot be ended is dropped 5 s later. The whole stop then
# takes at most about 16 s (24 with the second interrupt below), within the 30 s that ops/deploy/deploy.sh and ops/compose
# give it. Only a supervisor that hangs takes longer, until Docker kills it.
force_shutdown_after 5

# Load testing (FR-S.8, ADR 0039): the socket the load test's container checks in over, in a volume the deploy mounts
# (ops/deploy/load-test.sh). HostSeparation serves nothing else on it. Puma ends when it cannot open a listener, and load
# testing must never keep the app from starting: so what is not a socket is cleared away, a socket is tried in the folder
# first, and the listener is added only if that worked. If not, the Load test tab says "not answering".
unless (socket = ENV["LOAD_TEST_SOCKET"].to_s).empty?
  begin
    require "fileutils"
    require "socket"
    FileUtils.rm_rf(socket) if File.symlink?(socket) || !File.socket?(socket)
    trial = "#{socket}.try"
    FileUtils.rm_rf(trial)
    UNIXServer.new(trial).close
    File.unlink(trial)
    bind "unix://#{socket}"
    # At most 16 KB in a request on this socket. Puma sets each connection's limit before it reads the body.
    require "puma/client"
    Puma::Client.prepend(Module.new { def http_content_length_limit=(limit); super(@io.is_a?(UNIXSocket) ? 16_384 : limit); end })
  rescue SystemCallError, ArgumentError => e
    warn "[load test] no check-in socket, so load testing does not work until the next deploy: #{e.class}"
  end
end

# Run the Solid Queue supervisor inside of Puma for single-server deployments.
if ENV["SOLID_QUEUE_IN_PUMA"]
  plugin :solid_queue

  # To stop, the plugin interrupts Solid Queue's supervisor once and waits for it without a limit. A supervisor that was
  # forked a moment ago still has Puma's signal handler, which drops the interrupt: Puma would wait until Docker kills the
  # container (#677). A supervisor that took it is gone within its 5 s, so one that is there after 8 did not, and is
  # interrupted again.
  Puma::Plugins.find("solid_queue").prepend(Module.new do
    def stop_solid_queue_fork
      again = Thread.new do
        loop do
          sleep 8
          Process.kill(:INT, solid_queue_pid)
        end
      rescue SystemCallError, TypeError
        nil # it is gone, or was never started
      end
      super
    ensure
      again&.kill
    end
    private :stop_solid_queue_fork
  end)

  # One process, asked for with WEB_CONCURRENCY=1 or by `auto` on one CPU, is Puma's single mode, as when it is unset
  # (#535). In cluster mode the plugin forks Solid Queue from Puma's main process, and with one worker Puma loads the app
  # only in that worker (from 2 on it preloads it), so no job process would start.
  count = ENV["WEB_CONCURRENCY"].to_s.strip
  workers count unless count.empty? # as Puma reads it itself
  workers 0 if get(:workers) == 1
end

# Specify the PID file. Defaults to tmp/pids/server.pid in development.
# In other environments, only set the PID file if requested.
pidfile ENV["PIDFILE"] if ENV["PIDFILE"]
