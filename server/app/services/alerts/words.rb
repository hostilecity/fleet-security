module Alerts
  # A message in words (FR-6.5, ADR 0050): what the chat and email formatters (Slack, Teams, Email) send, and what the Alerts
  # pages show. From the same payload a webhook gets, and no more than it proves: what it does not know is said to be not
  # known, a list that is cut says how many there are, and what was over already is said to be.
  #
  # Names come from hosts, feeds and rule files. clean makes one line of each, without characters that hide or turn text, and
  # breaks what a mail or chat program would turn into a link. Each formatter then escapes for its own markup.
  module Words
    # One kind of event: a title, lines under it, and the page about it.
    Section = Data.define(:title, :lines, :url)

    LISTED = 10
    NAME_MAX = 100
    TITLE_MAX = 200
    CVES = 3
    CAUSES = { "update_failed" => "an update failed", "restart_loop" => "the agent kept restarting", "not_confirmed" => "an update was not confirmed in time", "stopped" => "an operator stopped it" }.freeze
    # Text that programs make a link of, though it leads where it says: a scheme, www., an address with a path, a port, a
    # query or a fragment, or a mail address. A bare name such as vm-01.example.lan stays as it is, since that is what most hosts are called.
    LINKS = %r{://|\bwww[.。．｡]|[.。．｡][[:alnum:]-]{2,}\.?[:/?#]|\b\d{1,3}(?:\.\d{1,3}){3}[:/?#]|@|\b(?:tel|sms|callto|sip|file|data|javascript):}i
    HIDDEN = /[\p{Cf}\p{Co}\p{Cn}]/ # zero-width, and what turns the writing direction

    module_function

    # A Section for each kind the message is about. listed: how many names a list has at most.
    def sections(message, listed: LISTED)
      (message["alerts"] || [ message ]).map { |part| Section.new(title: title(part), lines: lines(part, listed), url: part["url"]) }
    end

    # "6 hosts went offline".
    def title(message)
      hosts, subjects = message.values_at("host_count", "subject_count").map(&:to_i)
      where = hosts == 1 ? clean(message.dig("hosts", 0, "name")).presence || "1 host" : "#{number(hosts)} hosts"
      case message["kind"]
      when KNOWN_EXPLOITED then "Known exploited #{'flaw'.pluralize(subjects)} on #{where}"
      when HOST_OFFLINE then "#{where} went offline"
      when CIS_FAILED then subjects == 1 ? "Check failed on #{where}: #{check(message)}" : "#{number(subjects)} checks failed on #{where}"
      when DATA_STALE then "Data is out of date"
      when ROLLOUT_HALTED then "An update rollout stopped"
      when JOB_FAILED then subjects == 1 ? "A background job failed" : "#{number(subjects)} background jobs failed"
      when DIGEST then "Daily digest: #{count(message['event_count'].to_i, 'alert')}"
      else "Test message"
      end
    end

    # The whole message as plain text: an email's body, and what the page of a delivery shows for a chat or an email.
    def text(message)
      parts = sections(message)
      head = title(message) if message["alerts"]
      body = parts.map { |part| [ part.title, *part.lines, "#{LINK}: #{part.url}" ].join("\n") }
      [ head, *body, reason(message) ].compact.join("\n\n")
    end

    LINK = "Open in Fleet Security".freeze

    # Why it was sent, at its end.
    def reason(message)
      name = message.dig("rule", "name")
      name ? "Sent by the rule “#{clean(name)}”." : "Sent to test this destination."
    end

    def lines(message, listed)
      [ *about(message, listed), exceptions(message), over(message) ].compact
    end

    def about(message, listed)
      subjects = Array(message["subjects"])
      case message["kind"]
      when KNOWN_EXPLOITED
        rest(subjects.first(listed).map { |subject| flaw(subject) }, message["subject_count"], "flaw") << hosts_line(message, listed)
      when HOST_OFFLINE then offline(message, listed)
      when CIS_FAILED
        checks = rest(subjects.first(listed).map { |subject| clean(subject["title"] || subject["id"], TITLE_MAX) }, message["subject_count"], "check") if message["subject_count"].to_i > 1
        [ *checks, hosts_line(message, listed) ]
      when DATA_STALE
        rest(subjects.first(listed).map { |subject| "#{source(subject['id'])}, #{subject['updated_at'] ? time('last updated', subject['updated_at']) : 'never loaded'}" }, message["subject_count"], "source")
      when ROLLOUT_HALTED
        rest(subjects.first(listed).map { |subject| "Version #{clean(subject['version']).presence || 'not known'}: #{CAUSES.fetch(subject['cause'], 'why is not known')}" }, message["subject_count"], "rollout")
      when JOB_FAILED
        rest(subjects.first(listed).map { |subject| time("Failed on", subject["failed_at"]) }, message["subject_count"], "job")
      when TEST then [ "Alerts for this destination arrive here." ]
      end
    end

    def flaw(subject)
      cves = Array(subject["cves"])
      id = clean(subject["id"])
      return id if cves.empty?

      "#{cves.first(CVES).join(', ')}#{" and #{cves.size - CVES} more" if cves.size > CVES} (#{id})"
    end

    def offline(message, listed)
      hosts = Array(message["hosts"])
      return [ time("Last heard from", hosts.first["last_seen_at"]) ] if message["host_count"].to_i == 1 && hosts.any?

      rest(hosts.first(listed).map { |host| "#{clean(host['name'])}, #{time('last heard from', host['last_seen_at'])}#{', already over' if host['cleared']}" }, message["host_count"], "host")
    end

    # One host is in the title.
    def hosts_line(message, listed)
      total = message["host_count"].to_i
      return if total <= 1
      return "On #{count(total, 'host')}" if listed.zero? # a list there is no room for

      "On #{names(message['hosts'], total, first: listed) { |host| clean(host['name']) }}"
    end

    # "Web 01, Web 02, Web 03 and 4 more". total: how many there are, since a message lists only the first.
    def names(items, total, first: 3)
      names = Array(items).first(first).filter_map { |item| yield(item).presence }
      more = total.to_i - names.size
      more.positive? && names.any? ? "#{names.join(', ')} and #{number(more)} more" : names.to_sentence
    end

    # That failures came because an exception ended, not because a check broke. A message says how many on each check it lists
    # (exception_ended_count), or nothing when none did, so of more checks than it lists it is "at least".
    def exception_words(message)
      subjects = Array(message["subjects"])
      ended = subjects.sum { |subject| subject["exception_ended_count"].to_i }
      return if ended.zero?

      total = message["event_count"].to_i
      return "an exception ended" if ended >= total

      "#{'at least ' if message['subject_count'].to_i > subjects.size}#{number(ended)} of #{number(total)} because an exception ended"
    end

    def exceptions(message) = exception_words(message)&.upcase_first

    # What was over when the message was made: a host that came back, a flaw that was fixed.
    def over(message)
      total, cleared = message.values_at("event_count", "cleared_count").map(&:to_i)
      return if cleared.zero?
      return total == 1 ? "This was already over when the message was made." : "All #{number(total)} were already over when the message was made." if cleared >= total

      "#{number(cleared)} of #{number(total)} #{cleared == 1 ? 'was' : 'were'} already over when the message was made."
    end

    # A stale source as Data sources names it.
    def source(id)
      kind, name = id.to_s.split(":", 2)
      kind == "signal" ? { "kev" => "CISA KEV", "epss" => "EPSS" }.fetch(name, clean(name)) : "#{clean(name.to_s.split(':').first).capitalize} advisories"
    end

    def check(message) = clean(message.dig("subjects", 0, "title") || message.dig("subjects", 0, "id"), TITLE_MAX)

    # The lines, and how many more there are.
    def rest(lines, total, noun)
      more = total.to_i - lines.size
      more.positive? ? [ *lines, "and #{count(more, "more #{noun}")}" ] : lines
    end

    # "last updated 27 December 2026, 09:12 UTC".
    def time(what, value)
      "#{what} #{Time.iso8601(value.to_s).utc.strftime('%-d %B %Y, %H:%M UTC')}"
    rescue ArgumentError
      "#{what} a time that is not known"
    end

    # One line of text that hides nothing and becomes no link.
    def clean(text, max = NAME_MAX)
      line = text.to_s.scrub("").gsub(/[[:cntrl:]\u2028\u2029]/, " ").gsub(HIDDEN, "").squish.truncate(max, omission: "…")
      line.match?(LINKS) ? line.gsub("://", "[:]//").gsub(/[.。．｡]/, "[.]").gsub("@", "[at]").gsub(/\b(tel|sms|callto|sip|file|data|javascript):/i, '\1[:]') : line
    end

    def number(value) = ActiveSupport::NumberHelper.number_to_delimited(value)

    def count(value, noun) = "#{number(value)} #{noun.pluralize(value)}"

    private_class_method :lines, :about, :flaw, :offline, :hosts_line, :exceptions, :over, :rest, :time, :number, :count
  end
end
