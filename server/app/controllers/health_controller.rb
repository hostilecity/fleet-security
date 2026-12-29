# GET /health (P1-S11, P1-O01): unauthenticated and minimal, for monitoring and the operator's alerting. Answers
# 200 with {"status":"ok"} or 503 with {"status":"unhealthy"}, and names each check as ok, warning, or failing; it
# shows no versions, counts, paths, or error text (the log has the detail). A warning does not make the status
# unhealthy: it is something to fix that has not stopped anything yet. Served on the agent hostname and localhost
# only, like /up, which stays the container's liveness check.
#
# What each check looks at: HealthChecks, which GET /metrics reads too.
class HealthController < ActionController::API
  def show
    results = HealthChecks.run
    healthy = results.values.exclude?("failing")
    response.set_header("Cache-Control", "no-store")
    render json: { status: healthy ? "ok" : "unhealthy", checks: results }, status: healthy ? :ok : :service_unavailable
  end
end
