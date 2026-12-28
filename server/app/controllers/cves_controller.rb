# CVEs (CVE-SEARCH #554, FR-6.4; approved mockups cves.html, cve.html, cve-not-affected.html, cve-not-known.html): whether the
# fleet is affected by a CVE, with three answers and never two. Read-only, on a caught-up replica when one is configured,
# in a fixed number of statements whatever the fleet size.
#
# - index: the answers for up to FleetCves::MAX ids typed or pasted (?ids=), and the CVEs with the most affected hosts, as
#   last counted (ExposedCves). One id alone goes to its page.
# - show: one CVE's answer with its hosts, a list of them at a time (?hosts=, FleetCveHosts::LISTS) in pages.
class CvesController < ApplicationController
  LISTED = 25 # of ExposedCve
  FIXED_NAMED = 5
  # Enough for FleetCves::MAX of the longest ids with what is pasted around them.
  IDS_MAX = 10_000

  reads_from_replica only: %i[index show]

  def index
    @text = params[:ids].is_a?(String) ? params[:ids].first(IDS_MAX) : ""
    @ids, @not_ids = parse(@text)
    return redirect_to cve_path(@ids.first) if @ids.one? && @not_ids.empty?

    @freshness = Advisories::Freshness.statuses(refused: false)
    @signals = Signals::Freshness.statuses.index_by(&:signal)
    @answers = FleetCves.new(@ids) if @ids.any?
    @exposed = ExposedCve.ranked.limit(LISTED).to_a
    @exposed_at = ExposedCves.built_at
    @exposed_cves = FleetCves.new(@exposed.map(&:cve_id))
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
    @fixed = @hosts.recently_fixed(FIXED_NAMED)
    @besides = @cve.besides
    load_update
  end

  private

  # [the CVE ids in the text, what in it is none], each once in its order. Ids may be in either case, with anything but letters
  # and digits around them, and with any kind of dash, as text copied from a document has.
  def parse(text)
    words = text.scrub(" ").gsub(/\p{Pd}/, "-").split(/[\s,;]+/).map { |word| word.gsub(/\A[^\p{L}\p{N}]+|[^\p{L}\p{N}]+\z/, "") }.reject(&:empty?)
    ids, others = words.partition { |word| FleetCve.normalize(word) }
    [ ids.map { |id| FleetCve.normalize(id) }.uniq, others.uniq ]
  end

  # The update that can be offered: of the affected hosts with one waiting, no more than a batch takes, and those whose agent
  # runs the task now. The confirmation lists the rest with why, and checks all of it again (TaskBatches).
  def load_update
    most = TaskSettings.max_hosts_per_batch
    @work = @hosts.work(limit: most + 1)
    return if @work.fix_ids.empty? || @work.fix > most

    entry = TaskCatalog.current.entry("apply_package_updates")
    @updatable = Host.where(id: @work.fix_ids).to_a.count { |host| host.task_exclusion_reason(entry).nil? }
  end
end
