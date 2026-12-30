# What the set-up steps' own buttons do (UX-FIRSTRUN #545, FR-6.3; the page is the overview's, OverviewController#show). The starter checks
# are RuleImportsController#starter, and the other steps have their own pages.
class FirstRunsController < ApplicationController
  # Starts the import of every feed whose data was never imported, each as "Refresh now" on Data sources does: with its cool-down, its audit
  # entry, and the triage and signals that follow it. A second press, or a second operator's, starts nothing more.
  def advisories
    never = Advisories::Freshness.statuses(refused: false).select(&:never?).map { |status| Ecosystems.feed(status.ecosystem) }.uniq
    feeds = never.select { |feed| Advisories::Feeds.for(feed).configured? }
    started = feeds.map { |feed| Advisories::ManualRefresh.request!(actor: current_operator, feed:) }.count(&:accepted?)
    FirstRun.changed! if started.positive?
    return redirect_to root_path if started.positive? || feeds.empty?

    redirect_to root_path, notice: "An import was started moments ago."
  end

  # For this operator only, whatever is left to do. Not in the audit log: it changes nothing others see.
  def dismiss
    current_operator.update!(set_up_dismissed_at: Time.current) unless current_operator.set_up_dismissed_at
    redirect_to root_path
  end
end
