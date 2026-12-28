# Words for the Alerts pages (ALERT-UI #548): what a rule tells, what a message said, and what became of it, for someone who
# does not know the event kinds, HTTP libraries or address ranges behind them.
module AlertsHelper
  # A kind as the rule form offers it, and as a rule's line reads.
  WHEN = {
    Alerts::KNOWN_EXPLOITED => "A known exploited flaw is found", Alerts::HOST_OFFLINE => "A host goes offline", Alerts::CIS_FAILED => "A check fails",
    Alerts::DATA_STALE => "Data goes out of date", Alerts::ROLLOUT_HALTED => "An update rollout stops", Alerts::JOB_FAILED => "A background job fails"
  }.freeze
  # The kinds a rule's line can say more about than the form does.
  RULE_WHEN = WHEN.merge(Alerts::KNOWN_EXPLOITED => "A flaw on CISA’s list is found", Alerts::DATA_STALE => "Advisories, CISA KEV or EPSS go stale").freeze
  SEVERITY_CHOICES = { "low" => "Any", "medium" => "Medium and above", "high" => "High and above", "critical" => "Critical" }.freeze

  # What a message looks like for each kind, beside the form: [title, line]. Examples, never the fleet's own data.
  PREVIEWS = {
    Alerts::KNOWN_EXPLOITED => [ "Known exploited flaw on 2 hosts", "CVE-2026-90412: Web 03 and Web 09" ],
    Alerts::HOST_OFFLINE => [ "2 hosts went offline", "Web 03 and Web 09, since 09:12 UTC" ],
    Alerts::CIS_FAILED => [ "Check failed on 2 hosts: SSH does not let root log in", "Web 03 and Web 09" ],
    Alerts::DATA_STALE => [ "Data is out of date", "CISA KEV, last updated 7 days ago" ],
    Alerts::ROLLOUT_HALTED => [ "An update rollout stopped", "Version 1.4.0: an update failed" ],
    Alerts::JOB_FAILED => [ "A background job failed", "It failed at 09:12 UTC" ]
  }.freeze

  # "Today, 06:11", "19 December, 22:04", with the year when it is not this one. UTC, as the page or the column says.
  def alert_time(time, zone: false)
    tag.time("#{alert_day(time)}, #{time.utc.strftime('%H:%M')}#{' UTC' if zone}", datetime: time.utc.iso8601, title: utc(time))
  end

  def alert_day(time)
    day = time.utc.to_date
    today = Time.current.utc.to_date
    day == today ? "Today" : day.strftime(day.year == today.year ? "%-d %B" : "%-d %B %Y")
  end

  # When the next try is: at most half a day away, so the day only when it is another one.
  def alert_next_try(time)
    return alert_time(time, zone: true) unless time.utc.to_date == Time.current.utc.to_date

    tag.time("#{time.utc.strftime('%H:%M')} UTC", datetime: time.utc.iso8601, title: utc(time))
  end

  # The kinds, the hosts, and the severity a rule takes: "A host goes offline or a check fails, tag web, high and above".
  def alert_rule_words(rule)
    words = if rule.kinds.size == Alerts::KINDS.size then "Everything there is an alert for"
    else (Alerts::KINDS.keys & rule.kinds).map { |kind| RULE_WHEN.fetch(kind).downcase_first }.to_sentence(two_words_connector: " or ", last_word_connector: " or ").upcase_first
    end
    about_hosts = rule.kinds.any? { |kind| Alerts::KINDS.fetch(kind).host }
    hosts = rule.tags.any? ? "#{'tag'.pluralize(rule.tags.size)} #{rule.tags.to_sentence(two_words_connector: ' or ', last_word_connector: ' or ')}" : ("on any host" if about_hosts)
    severity = SEVERITY_CHOICES.fetch(Alerts::SEVERITIES.key(rule.min_severity)).downcase_first if rule.min_severity > 1
    [ words, hosts, severity ].compact.join(", ")
  end

  def alert_rule_state(rule)
    return tag.span("Paused", class: "lamp awaiting") if rule.paused_at
    return safe_join([ tag.span("Not sending", class: "lamp awaiting"), tag.span("#{rule.alert_destination.name} is paused", class: "state-note") ]) if rule.alert_destination.paused_at

    tag.span("On", class: "lamp online")
  end

  # When a message last arrived. When the newest did not, that comes first. Deliveries are kept for the retention window, so
  # for an older rule "never" would be more than is known.
  def alert_last_sent(rule, at, newest)
    if newest && newest.state != "delivered"
      word, lamp = if newest.expired? then [ "Not sent", "offline" ]
      elsif newest.state == "failed" then %w[Failed offline]
      else [ "Trying again", "stale" ]
      end
      return safe_join([ tag.span(word, class: [ "lamp", lamp ]), tag.span(safe_join([ alert_time(newest.last_attempt_at || newest.created_at, zone: true), ". Last arrived: ", alert_arrived(rule, at) ]), class: "state-note") ])
    end
    alert_arrived(rule, at)
  end

  def alert_arrived(rule, at)
    return at.to_date == Time.current.utc.to_date ? alert_time(at, zone: true) : tag.time(alert_day(at), datetime: at.iso8601, title: utc(at)) if at

    window = Setting.retention_window
    rule.created_at < window.ago ? "Not in the last #{window.in_days.to_i} days" : "Never"
  end

  def alert_count_words(count)
    return count.number.zero? ? "None this month" : "#{number_with_delimiter(count.number)} this month" if count.whole

    count.number.zero? ? "Not counted yet" : "At least #{number_with_delimiter(count.number)} this month"
  end

  def alert_tag_options(form, tags, hosts)
    current = form.tags.map { |tag| Host.normalize_tag(tag) }.compact_blank.uniq
    choices = [ [ "All hosts, #{number_with_delimiter(hosts)}", "" ], *tags.map { |tag, count| [ "Tag #{tag}, #{pluralize(number_with_delimiter(count), 'host')}", tag ] } ]
    # A rule made on the command line can have several tags, or one that no host has now: kept unless another is chosen.
    choices << [ "#{'Tag'.pluralize(current.size)} #{current.to_sentence(two_words_connector: ' or ', last_word_connector: ' or ')}#{', no hosts now' if current.one?}", current.join(",") ] if current.many? || (current - tags.keys).any?
    options_for_select(choices, current.join(","))
  end

  # The host, without the port every https address has.
  def alert_address(destination) = destination.address.delete_suffix(":443")

  def alert_used_by(counts)
    total, paused = counts
    return "No rule" unless total

    "#{pluralize(total, 'rule')}#{", #{paused == total ? 'all' : paused} paused" if paused.positive? && total > 1}#{', paused' if paused == 1 && total == 1}"
  end

  # What a message says, in a line: "6 hosts went offline".
  def alert_title(delivery)
    message = delivery.message
    hosts, subjects = message.values_at("host_count", "subject_count").map(&:to_i)
    where = hosts == 1 ? message.dig("hosts", 0, "name") || "1 host" : "#{number_with_delimiter(hosts)} hosts"
    case delivery.kind
    when Alerts::KNOWN_EXPLOITED then "Known exploited #{'flaw'.pluralize(subjects)} on #{where}"
    when Alerts::HOST_OFFLINE then "#{where} went offline"
    when Alerts::CIS_FAILED then subjects == 1 ? "Check failed on #{where}: #{alert_check(message)}" : "#{number_with_delimiter(subjects)} checks failed on #{where}"
    when Alerts::DATA_STALE then "Data is out of date"
    when Alerts::ROLLOUT_HALTED then "An update rollout stopped"
    when Alerts::JOB_FAILED then subjects == 1 ? "A background job failed" : "#{number_with_delimiter(subjects)} background jobs failed"
    else "Test message"
    end
  end

  # What it is about, under its title: the rule, and the first of what the title counts.
  def alert_detail(delivery)
    return delivery.sent_by_operator ? "Sent by #{delivery.sent_by_operator.display_name}" : "Sent from the command line" if delivery.kind == Alerts::TEST

    message = delivery.message
    hosts = alert_names(message["hosts"], message["host_count"]) { |host| host["name"] }
    about = case delivery.kind
    when Alerts::KNOWN_EXPLOITED
      flaws = Array(message["subjects"]).flat_map { |subject| subject["cves"].presence || [ subject["id"] ] }.uniq
      "#{flaws.first}#{" and #{flaws.size - 1} more" if flaws.size > 1}: #{hosts}"
    when Alerts::CIS_FAILED
      # One check is in the title, and so is one host.
      message["subject_count"].to_i == 1 ? (hosts if message["host_count"].to_i > 1) : alert_names(message["subjects"], message["subject_count"], first: 1) { |subject| subject["title"] || subject["id"] }
    when Alerts::DATA_STALE then alert_names(message["subjects"], message["subject_count"]) { |subject| alert_source_name(subject["id"].to_s) }
    when Alerts::ROLLOUT_HALTED then alert_names(message["subjects"], message["subject_count"]) { |subject| "version #{subject['version']}" }
    when Alerts::HOST_OFFLINE then hosts if message["host_count"].to_i > 1 # one host is in the title
    end
    again = "sent again by #{delivery.sent_by_operator.display_name}" if delivery.sent_by_operator
    rule = message.dig("rule", "name") unless delivery.kind == Alerts::KNOWN_EXPLOITED # the flaw says more
    [ [ rule, about ].compact_blank.join(": "), alert_exception_words(message), again ].compact_blank.join(", ")
  end

  # [the lamp's class, its word, the line under it]
  def alert_result(delivery)
    tries = delivery.attempts
    paused = delivery.alert_destination.paused_at
    return [ "offline", "Not sent", "Over #{Alerts::Deliver::EXPIRES.in_days.to_i} days old, so it is not sent any more" ] if delivery.expired?

    case delivery.state
    when "delivered"
      seconds = delivery.delivered_at - delivery.last_attempt_at
      [ "online", "Delivered", "Answered #{delivery.response_code} #{tries == 1 ? "in #{number_with_precision(seconds, precision: 1)} s" : "on try #{tries}"}" ]
    when "failed"
      [ "offline", "Failed", [ alert_error_words(delivery.error), ("Tried #{tries} times" if tries > 1) ].compact.join(". ") ]
    when "sending" then [ "pending", "Sending", "Try #{tries} of #{Alerts::Deliver::TRIES}" ]
    else
      word = tries.zero? ? "Waiting" : "Trying again"
      held = paused ? "Held until #{delivery.alert_destination.name} is resumed" : nil
      problem = alert_error_words(delivery.error) if tries.positive?
      due = safe_join([ "#{tries.zero? ? 'First try' : "Try #{tries + 1} of #{Alerts::Deliver::TRIES}"} at ", alert_next_try(delivery.next_attempt_at) ]) unless held
      [ (paused || tries.zero? ? "awaiting" : "stale"), (paused ? "Held" : word), safe_join([ problem, held || due ].compact, ". ") ]
    end
  end

  # The answer to "Send test", in a sentence.
  def alert_test_words(delivery)
    name = delivery.alert_destination.name
    return "#{name} took the test message. It answered #{delivery.response_code}." if delivery.state == "delivered"

    "The test message did not reach #{name}. #{alert_error_words(delivery.error)}."
  end

  # Why an address is refused (Alerts::AddressGuard::REFUSED), after "which is".
  REFUSED_ADDRESSES = {
    "loopback" => "this server itself", "unspecified" => "this server itself", "link-local" => "an address that works only between directly connected machines",
    "site-local" => "an old kind of private address that is not used any more", "multicast" => "a group of machines, not one", "reserved" => "an address set aside for special use",
    "cloud metadata" => "a cloud provider's internal service that can hand out passwords and keys"
  }.freeze
  CONNECTION_ERRORS = { "ECONNREFUSED" => "Nothing accepts connections at that address and port", "EHOSTUNREACH" => "This server has no route to it", "ENETUNREACH" => "This server has no route to it",
                        "ECONNRESET" => "It closed the connection without an answer", "EOFError" => "It closed the connection without an answer" }.freeze

  # What a try's recorded error (Alerts::Webhook, AddressGuard, Deliver) means, without a full stop.
  def alert_error_words(error)
    case error.to_s
    when /\A(\S+) resolves to (\S+) \((.+)\), where/ then alert_refusal_words($1, $2, $3)
    when /\A(\S+) has no address/ then "No address was found for the name #{$1}"
    when /\A(\S+) could not be looked up within (\d+) seconds/ then "The name #{$1} could not be looked up within #{$2} seconds"
    when /\Athe URL('s port)? (.+)/ then "The address#{$1} #{$2}" # the form calls it an address
    when /\AHTTP (\d+): redirects/ then "Answered #{$1}, which sends the message on to another address. That is not followed: enter the final address"
    when /\AHTTP (\d+)/ then "Answered #{$1}"
    when /\Acould not connect in time/ then "No connection within #{Alerts::Webhook::CONNECT_TIMEOUT} seconds"
    when /\ATLS failed: certificate verify failed \((.+)\)/ then "Its certificate is not trusted: #{$1}"
    when /\ATLS failed/ then "No secure connection could be made"
    when /\Athe connection failed \((.+)\)/ then CONNECTION_ERRORS.fetch($1, "The connection failed")
    when /cannot be decrypted/ then "Its address can no longer be read, because this server's encryption key changed. Add the destination again"
    when /\Aan error on this server/ then "Something went wrong on this server"
    when /\A(not delivered within \d+ days)(?:; (.+))?/ then [ $1.upcase_first, (alert_error_words($2) if $2) ].compact.join(". ")
    else error.to_s.upcase_first
    end
  end

  # What is wrong with a value, in a sentence, for beside its field (Alerts::Setup::Problem).
  def alert_problem_words(problem)
    kinds = problem.kinds.map { |kind| "“#{WHEN.fetch(kind)}”" }.to_sentence
    text = case problem.field
    when :kinds then "Choose at least one"
    when :tags then kinds.present? ? "#{kinds} #{problem.kinds.one? ? 'is' : 'are'} not about a host. Choose all hosts, or make another rule for #{problem.kinds.one? ? 'it' : 'them'}" : problem.message.upcase_first
    when :min_severity then kinds.present? ? "#{kinds} #{problem.kinds.one? ? 'is' : 'are'} never this severe, so the rule would not send #{problem.kinds.one? ? 'it' : 'them'}" : "Choose a severity"
    when :url then alert_error_words(problem.message)
    else problem.message.upcase_first
    end
    text.end_with?("/") ? text : "#{text}."
  end

  # { field => what is wrong with it }, for a form.
  def alert_problems(problems) = Array(problems).to_h { |problem| [ problem.field, alert_problem_words(problem) ] }

  private

  # "Web 01, Web 02, Web 03 and 4 more". total: how many there are, since a message lists only the first.
  def alert_names(items, total, first: 3)
    names = Array(items).first(first).filter_map { |item| yield(item).presence }
    more = total.to_i - names.size
    more.positive? && names.any? ? "#{names.join(', ')} and #{number_with_delimiter(more)} more" : names.to_sentence
  end

  def alert_check(message) = message.dig("subjects", 0, "title") || message.dig("subjects", 0, "id")

  # That failures came because an exception ended, not because a check broke. A message says how many on each check it lists
  # (exception_ended_count), or nothing when none did, so of more checks than it lists it is "at least".
  def alert_exception_words(message)
    subjects = Array(message["subjects"])
    ended = subjects.sum { |subject| subject["exception_ended_count"].to_i }
    return if ended.zero?

    total = message["event_count"].to_i
    return "an exception ended" if ended >= total

    "#{'at least ' if message['subject_count'].to_i > subjects.size}#{number_with_delimiter(ended)} of #{number_with_delimiter(total)} because an exception ended"
  end

  # A stale source as Data sources names it.
  def alert_source_name(id)
    kind, name = id.split(":", 2)
    kind == "signal" ? { "kev" => "CISA KEV", "epss" => "EPSS" }.fetch(name, name) : "#{name.to_s.split(':').first.to_s.capitalize} advisories"
  end

  def alert_refusal_words(host, address, why)
    reason = REFUSED_ADDRESSES.fetch(why, "an IPv4 address written in a longer form. Enter the IPv4 address itself")
    subject = host.delete("[]") == address ? "#{address} is" : "#{host} leads to #{address}, which is"
    "#{subject} #{reason}. Alerts are never sent there"
  end
end
