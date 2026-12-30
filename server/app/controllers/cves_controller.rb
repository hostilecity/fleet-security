# CVEs (CVE-SEARCH #554, FR-6.4; approved mockups cves.html, cve.html, cve-not-affected.html, cve-not-known.html): whether the
# fleet is affected by a CVE, with three answers and never two. Read-only, on a caught-up replica when one is configured,
# in a fixed number of statements whatever the fleet size.
#
# - index: the answers for up to FleetCves::MAX ids typed or pasted (?ids=), and the CVEs with the most affected hosts, as
#   last counted (ExposedCves). One id alone goes to its page.
# - search: the form. A POST, since the server takes no address over 10,240 bytes, and a scanner's report is longer: it leads
#   to index with the text, or, of a long one, with its first ids, how many it had (?given=) and whether it had other text (?rest=).
#   A text over CveText::MAX is not read, and the page says so (?long=).
# - show: one CVE's answer with its hosts, a list of them at a time (?hosts=, FleetCveHosts::LISTS) in pages.
class CvesController < ApplicationController
  LISTED = 25 # of ExposedCve
  FIXED_NAMED = 5
  # The longest query a text is sent on in whole; more than FleetCves::MAX of the longest ids need.
  QUERY_MAX = 4_000
  GIVEN_MAX = 1_000_000

  reads_from_replica only: %i[index show]

  def index
    @text = text
    @ids, @not_ids = CveText.new(@text).then { |read| [ read.ids, read.others ] }
    @long = params[:long].present?
    @rest = params[:rest].present?
    @given = [ params[:given].to_s.to_i.clamp(0, GIVEN_MAX), @ids.size ].max
    return redirect_to cve_path(@ids.first) if @ids.one? && @not_ids.empty? && !@rest

    @freshness = Advisories::Freshness.statuses(refused: false)
    @signals = Signals::Freshness.statuses.index_by(&:signal)
    @answers = FleetCves.new(@ids) if @ids.any?
    *@exposed, @more_exposed = ExposedCve.ranked.limit(LISTED + 1).to_a.then { |list| [ *list.first(LISTED), list.size > LISTED ] }
    @no_hosts = @exposed.empty? && Host.active.none? # no CVE is then no answer (#545)
    @exposed_at = ExposedCves.built_at
    @exposed_cves = FleetCves.new(@exposed.map(&:cve_id))
  end

  def search
    query = { ids: text }
    if text.bytesize > CveText::MAX then query = { long: 1 }
    elsif query.to_query.bytesize > QUERY_MAX
      read = CveText.new(text)
      query = { ids: read.ids.first(FleetCves::MAX).join(" "), given: (read.ids.size if read.ids.size > FleetCves::MAX), rest: (1 if read.others.any?) }.compact
    end
    redirect_to cves_path(query), status: :see_other
  end

  def show
    id = FleetCve.normalize(params[:id])
    return redirect_to cves_path(ids: params[:id]) unless id
    return redirect_to cve_path(id) unless id == params[:id]

    @cve = FleetCve.new(id)
    @signals = Signals::Freshness.statuses.index_by(&:signal)
    @hosts = FleetCveHosts.new(@cve)
    @figures = @hosts.figures
    # Named nowhere in the data, or only by advisories withdrawn since: there is nothing to say of any host. Findings kept on a
    # host from before the withdrawal are said all the same.
    return render :not_known if @cve.named.empty? && @figures.affected.zero?

    @list = FleetCveHosts::LISTS.key?(params[:hosts]) ? params[:hosts] : @hosts.first_list
    @page = @hosts.page(@list, **KeysetPage.cursor(params)) if @list
    @deadlines = CveDeadlines.new(@cve, @list == "affected" ? @page.rows : [])
    @fixed = @hosts.recently_fixed(FIXED_NAMED)
    load_update
  end

  private

  def text = params[:ids].is_a?(String) ? params[:ids] : ""

  # The update that can be offered: of the affected hosts with one waiting, no more than a batch takes, and those whose agent
  # runs the task now. The confirmation lists the rest with why, and checks all of it again (TaskBatches).
  def load_update
    most = TaskSettings.max_hosts_per_batch
    @work = @hosts.work(limit: most + 1)
    return if @work.update_ids.empty? || @work.updatable > most

    entry = TaskCatalog.current.entry("apply_package_updates")
    @updatable = Host.where(id: @work.update_ids).to_a.count { |host| host.task_exclusion_reason(entry).nil? }
  end
end
