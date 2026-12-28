module OperatorApi
  module V1
    # GET /metrics (OPS-METRICS #580, ADR 0045, FR-6.14): the server's metrics in Prometheus' text format (FleetMetrics), on the
    # private agent hostname. Outside /api/operator/v1, at the path Prometheus asks for by default, but behind the same
    # base: the lockout, a service credential (Prometheus sends it as its Bearer token), the read limit and the scope come
    # first, for every scrape, so a revoked credential stops at once whatever is cached. Errors are the API's JSON.
    #
    # A scrape is whole or fails: when a source cannot be read the answer is a 500, which Prometheus records as up = 0,
    # never a page with some series missing. One thread of the process builds at a time (FleetMetrics.text): a scrape that
    # finds one at work and no recent answer gets 503 overloaded at once, instead of holding a second thread. Query parameters are ignored, as Prometheus' exporters do.
    class MetricsController < BaseController
      CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8".freeze

      RETRY_AFTER = 5

      requires_scope "metrics:read", :show

      def show
        response.headers["Cache-Control"] = "no-store"
        render plain: FleetMetrics.text, content_type: CONTENT_TYPE
      rescue FleetMetrics::Busy
        @retry_after = RETRY_AFTER
        raise AgentApi::Overloaded
      end
    end
  end
end
