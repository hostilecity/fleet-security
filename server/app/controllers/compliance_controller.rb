# Compliance results (P2-D05, FR-2.5; approved mockup docs/mockups/enterprise/compliance.html): the fleet's CIS-aligned pass
# rate without and with exceptions, its failures by severity, the checks that fail worst first, and the hosts with the lowest
# pass rates. hosts lists every active host with the filters, all in the URL, in keyset pages of 100 (#193); a link with one
# of them that still names the page above goes on there. CIS-aligned checks only since the owner's decision of 2026-12-03
# (#335); any other parameter is ignored. Read-only, in a fixed number of queries whatever the fleet size.
class ComplianceController < ApplicationController
  reads_from_replica only: %i[index hosts] # a caught-up replica when one is configured (#198)

  LIST = %i[q tag distribution status cis sort after before].freeze
  CHECKS = 8
  LOWEST_HOSTS = 6

  before_action :list_moved, only: :index
  before_action { @totals = FleetCompliance.cis_totals }
  before_action { @rules_defined = CisRule.exists? }

  def index
    return if @totals.hosts.zero?

    @checks = FailingChecks.new(limit: CHECKS)
    @rows = @totals.cis_evaluated.zero? ? [] : FleetCompliance.new({ sort: "pass_rate" }, per_page: LOWEST_HOSTS).rows
    @recounting = CisExceptions::Recount.queued?
  end

  def hosts
    @compliance = FleetCompliance.new(params.permit(*LIST))
    @rows = @totals.hosts.zero? ? [] : @compliance.rows
    @total = @compliance.filtered? ? @compliance.total(@totals) : @totals.hosts
    @tags = FleetCompliance.tags
  end

  private

  def list_moved
    list = params.permit(*LIST).to_h.compact_blank
    redirect_to compliance_hosts_path(list), status: :moved_permanently if list.any?
  end
end
