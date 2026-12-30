# The set-up steps' words and buttons (UX-FIRSTRUN #545, FR-6.3; approved mockup docs/mockups/enterprise/first-run.html). FirstRun says what
# state each step is in and why; a button does the step, or leads to the page that does.
module FirstRunHelper
  # What a step's mark says to a screen reader, and its icon.
  SETUP_STATES = { done: [ "Done", :done ], going: [ "Under way", :going ], now: [ "Now", :now ], later: [ "Not started", :later ] }.freeze
  SETUP_TITLES = {
    advisories: "Import advisory data", checks: "Add the starter checks", agent: "Install your first agent", report: "Get its first report", second_factor: "Turn on your second factor"
  }.freeze

  def setup_words(first_run, step) = send(:"setup_#{step.key}_words", first_run, step)

  # The step's button, or nil when there is nothing to press: the one to press now is the filled one.
  def setup_button(first_run, step)
    label, path, options = send(:"setup_#{step.key}_button", first_run, step)
    return unless label

    css = "btn#{' quiet' unless step.now?}"
    options ? button_to(label, path, **options, class: css, form_class: "act") : link_to(label, path, class: "#{css} act")
  end

  # The distributions of these profiles, in a sentence.
  def setup_names(profiles) = to_sentence(profiles.map { |profile| Ecosystems.distribution_name(profile) }, two_words_connector: " and ", last_word_connector: " and ")

  private

  def setup_advisories_words(first_run, step)
    missing = setup_names(first_run.advisories_missing.map(&:ecosystem))
    return "#{setup_names(first_run.advisory_statuses.map(&:ecosystem))}, #{seen_ago(first_run.advisory_statuses.map(&:updated_at).min)}." if step.done?
    return "Importing #{missing}. This takes a few minutes." if step.going?
    return "The last import for #{setup_names(first_run.advisories_failed.map(&:ecosystem))} did not finish." if step.why == :failed

    step.why == :no_feed ? "This server downloads none, so upload a file." : "Known vulnerabilities in #{missing}."
  end

  def setup_advisories_button(_first_run, step)
    return if step.done? || step.going?

    step.why ? [ "Open data sources", data_sources_path ] : [ "Import now", first_run_advisories_path, {} ]
  end

  def setup_checks_words(first_run, step)
    return (step.why == :all_off ? "Every check is turned off." : "CIS-aligned, for #{setup_names(CisRules::STARTER_FILES.keys)}.") unless step.done?

    counts = first_run.checks_by_profile.select { |_, count| count.positive? }.map { |profile, count| "#{count} for #{Ecosystems.distribution_name(profile)}" }
    counts.any? ? "#{counts.join(', ')}." : "#{pluralize(first_run.checks_enabled, 'check')}."
  end

  def setup_checks_button(_first_run, step)
    step.done? || step.why ? [ "See the checks", rules_path ] : [ "Add the checks", starter_import_rules_path, {} ]
  end

  def setup_agent_words(first_run, step)
    return (first_run.hosts.positive? ? setup_joined(first_run) : "Its installer is waiting for you.") if step.done?

    step.why == :no_release ? "This server has no agent to install yet. Import one first." : "On a #{setup_names(Ecosystems.supported).sub(' and ', ' or ')} machine. The page gives you each command to copy."
  end

  def setup_agent_button(_first_run, step)
    return if step.done?

    step.why == :no_release ? [ "Import an agent", agents_path ] : [ "Install an agent", agent_install_path ]
  end

  def setup_report_words(first_run, step)
    name = first_run.host&.name
    case step.why
    when :not_evaluated then "#{name} has reported, but cannot be evaluated."
    when :silent then "#{name} joined, but has not reported its packages."
    when :no_advisories then "#{name} is evaluated once the advisory data is in."
    else step.going? ? "The lamp of #{name} lights here in a few minutes." : "Approve it with the code the installer prints. Its lamp lights here a few minutes later."
    end
  end

  def setup_report_button(first_run, step)
    case step.why
    when :approve then [ "Approve it", onboard_path ]
    when :not_evaluated then [ "See why", vulnerabilities_host_path(first_run.host) ]
    when :silent then [ "See the host", host_path(first_run.host) ]
    end
  end

  def setup_joined(first_run) = first_run.hosts == 1 ? "#{first_run.host.name} has joined." : "#{number_with_delimiter(first_run.hosts)} hosts have joined."

  def setup_second_factor_words(_first_run, step) = step.done? ? "On." : "Needed before you can run tasks."
  def setup_second_factor_button(_first_run, step) = (step.done? ? nil : [ "Set up", setup_second_factor_path ])
end
