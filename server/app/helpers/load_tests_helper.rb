# The Load test tab's words (FR-S.8, mockups docs/mockups/load-test).
module LoadTestsHelper
  HOST_CHOICES = [ 300, 1_000 ].freeze
  SLOW_MS = 500
  # How a test ended, in the list and the summary.
  ENDS = { "time" => "Time limit", "interrupted" => "Interrupted", "deploy" => "Ended by a deploy" }.freeze
  # Why one stopped by itself: the title, and the sentence with its time (%<at>s) and figures.
  STOPS = {
    "slow" => [ "your real server was slowing down", "At %<at>s it took more than a second to answer, three times in a row." ],
    "unanswered" => [ "your real server stopped answering", "It did not answer for 30 seconds, until %<at>s." ],
    "jobs" => [ "your real server needs attention", "Its background jobs stopped running at %<at>s." ],
    "database" => [ "your real server needs attention", "Its database had a problem at %<at>s." ],
    "live_updates" => [ "your real server needs attention", "Its live updates stopped at %<at>s." ],
    "hosts_offline" => [ "real hosts went offline", "%<figure>s of your %<online>s hosts were no longer online at %<at>s." ],
    "disk" => [ "the disk was filling up", "Only %<size>s was free at %<at>s." ],
    "memory" => [ "the server was running out of memory", "Only %<size>s was free at %<at>s." ],
    "process" => [ "the simulated server failed", "It stopped by itself at %<at>s. This says nothing about your real server." ],
    "disk_slow" => [ "the disk was too slow", "It did not answer for 5 seconds at %<at>s." ],
    "disk_used" => [ "the test used too much disk", "It used %<size>s and should have needed %<needed>s." ],
    "setup_time" => [ "the set-up took too long", "It was not done after %<figure>s minutes." ]
  }.freeze

  def load_test_clock(time) = time.utc.strftime("%H:%M UTC")

  def load_test_end(run)
    return "Stopped by #{run.stopped_by.display_name}" if run.by_operator?

    ENDS.fetch(run.end_reason) { "Stopped automatically: #{STOPS.fetch(run.end_reason).first}" }
  end

  # [title, detail] of the notice on a test that did not end as asked, or nil.
  def load_test_end_notice(run)
    at = load_test_clock(run.ended_at)
    case run.end_reason
    when "operator", "time" then nil
    when "interrupted" then [ "Interrupted.", "The server or the test restarted at #{at}." ]
    when "deploy" then [ "Ended by a deploy.", "A new version was deployed at #{at}." ]
    else
      title, detail = STOPS.fetch(run.end_reason)
      [ "Stopped automatically: #{title}.", format(detail, at:, figure: run.end_figure, online: run.online_at_start, size: number_to_human_size(run.end_figure),
                                                   needed: number_to_human_size(LoadTest::Limits.disk_needed(run.hosts, run.data))) ]
    end
  end

  OWN_LIMIT = "The simulated hosts could not send any faster. That is the test's own limit, not your server's.".freeze

  # [headline, detail] of a running test. How the server copes is said once every host had the time to come online.
  def load_test_now(run)
    online = run.hosts_online.to_i
    headline = online >= run.hosts ? "All #{pluralize(number_with_delimiter(run.hosts), 'host')} are online" : "#{pluralize(number_with_delimiter(online), 'host')} online"
    detail = if run.own_limit then OWN_LIMIT
    elsif run.fell_behind || online < run.hosts && (run.all_online_at || run.running_at.before?(2.minutes.ago)) then "The server is not keeping up."
    elsif online >= run.hosts then "The server is keeping up. Its limit is higher."
    else "They are coming online."
    end
    [ headline, detail ]
  end

  # [headline, detail] of a finished one. Nothing is said of the server's limit but what was seen.
  def load_test_result(run)
    hosts = pluralize(number_with_delimiter(run.hosts), "host")
    data = ", with light data" if run.data == "light"
    removed = "The simulated fleet has been removed."
    if run.hosts_online.nil? then [ "#{number_with_delimiter(run.hosts_done)} of #{hosts} made", removed ]
    elsif run.kept_all? then [ "All #{hosts} stayed online#{data}", "Its limit is higher. #{removed}" ]
    elsif run.own_limit then [ "Limit not found", "#{OWN_LIMIT} #{removed}" ]
    elsif run.all_online_at.nil? then [ "Limit not found", "The test ended before every host was online. #{pluralize(number_with_delimiter(run.hosts_online), 'host')} #{run.hosts_online == 1 ? 'was' : 'were'} online. #{removed}" ]
    else [ "This server did not keep up with #{hosts}#{data}", "#{load_test_shortfall(run)} #{removed}" ]
    end
  end

  def load_test_shortfall(run)
    return "At the least, #{number_with_delimiter(run.lowest_online)} were online." if run.lowest_online < run.hosts

    "They stayed online, but not every request was answered in time."
  end

  # In the list of tests.
  def load_test_kept(run)
    if run.hosts_online.nil? then "None"
    elsif run.kept_all? then "#{number_with_delimiter(run.hosts)} (all)"
    elsif run.own_limit || run.all_online_at.nil? then "Not found"
    else "Fewer than #{number_with_delimiter(run.hosts)}"
    end
  end

  # [title, lines] of the box that says when the server is small for a test, or nil.
  def load_test_size(sizing)
    hosts = pluralize(number_with_delimiter(sizing.hosts), "active host")
    lines = load_test_short(sizing)
    if sizing.beyond_any_server?
      [ "No single server is expected to keep #{number_with_delimiter(sizing.hosts)} hosts active.",
        [ "Perhaps #{number_with_delimiter(sizing.perhaps)} stay online on this one. That is an estimate until a test has run.", *lines ] ]
    elsif lines.any? then [ "This server is small for #{hosts}.", [ *lines, "You can still start. The test shows how many stay online." ] ]
    end
  end

  # A line for each thing that is short: what there is, and about what the test needs.
  def load_test_short(sizing)
    cores = ->(count) { pluralize(count == count.floor ? count.to_i : count, "CPU core") }
    sizing.short.map do |what|
      case what
      when :cores
        sizing.cores_set_by_hand? ? "Tests may use #{cores.(sizing.limit_cores)}; this one needs about #{sizing.cores_for_requests.ceil}." : "It has #{cores.(sizing.cores)}; this test needs about #{sizing.cores_needed}."
      when :settings then "Its settings use about #{cores.(sizing.web_processes)} for requests; this test needs about #{sizing.cores_for_requests.ceil}."
      when :memory
        if sizing.memory_set_by_hand? then "Tests may use #{number_to_human_size(sizing.limit_memory)} of memory; this one needs about #{sizing.memory_of_test.fdiv(LoadTest::Limits::GB).ceil} GB."
        else "It has #{sizing.memory.fdiv(LoadTest::Limits::GB).ceil} GB of memory; this test needs about #{sizing.memory_needed} GB."
        end
      end
    end
  end

  def load_test_number(value) = number_with_delimiter(value < 10 && value % 1 != 0 ? value.round(1) : value.round)

  def load_test_a_second(value) = "#{load_test_number(value)} a second"

  # How the real server is doing during a test. A check that failed before the test does not end it, but is not normal.
  def load_test_real_server(check_in)
    lamp, words = if LoadTest::RealServer.failing.any? then [ "offline", "Needs attention" ]
    elsif check_in.report["answer_ms"].to_i > SLOW_MS then [ "stale", "Slow" ]
    else [ "online", "Normal" ]
    end
    tag.span(words, class: "lamp #{lamp}")
  end

  # "about 1 minute", "about 6 minutes".
  def load_test_about(seconds) = "about #{pluralize([ (seconds / 60.0).round, 1 ].max, 'minute')}"

  # What is left of the set-up, from how fast it went so far.
  def load_test_time_left(run)
    return "Making the first hosts" if run.hosts_done.zero?

    seconds = (Time.current - run.created_at) / run.hosts_done * (run.hosts - run.hosts_done)
    seconds < 60 ? "Less than a minute left" : "#{load_test_about(seconds).upcase_first} left"
  end

  def load_test_minutes(minutes) = pluralize(minutes / 60, "hour")
end
