# The Load test tab's words (FR-S.8, mockups docs/mockups/load-test).
module LoadTestsHelper
  HOST_CHOICES = [ 300, 1_000, 5_000, 10_000 ].freeze
  SLOW_MS = 500
  ARRIVALS = { "gradual" => "Gradually", "together" => "All at once", "offline" => "Stay offline" }.freeze
  # The same beside the data of a running test.
  ARRIVING = { "gradual" => "Hosts come online gradually", "together" => "Hosts come online all at once", "offline" => "Hosts stay offline" }.freeze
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
    "setup_stuck" => [ "the set-up got stuck", "It got no further for %<figure>s minutes." ],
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

  # [headline, detail] of a running test. What was seen of the server comes first, and nothing is said before it was.
  def load_test_now(run)
    online = run.hosts_online.to_i
    headline = online >= run.hosts ? "All #{pluralize(number_with_delimiter(run.hosts), 'host')} are online" : "#{pluralize(number_with_delimiter(online), 'host')} online"
    detail = if run.catching_up? && (run.fell_behind || !run.own_limit) then "The server has not caught up yet."
    elsif run.not_kept_up? then [ "The server is not keeping up.", load_test_gave_out(run) ].compact.join(" ")
    elsif run.own_limit then OWN_LIMIT
    elsif run.held? then "The server is keeping up. Its limit is higher."
    elsif run.judged? then "The server is keeping up."
    elsif run.all_online_at then "Still measuring."
    else "They are coming online."
    end
    [ headline, detail ]
  end

  # [headline, detail] of a finished one. Nothing is said of the server's limit but what was seen.
  def load_test_result(run)
    hosts = pluralize(number_with_delimiter(run.hosts), "host")
    data = ", with light data" if run.data == "light"
    removed = "The simulated fleet has been removed."
    return [ "#{number_with_delimiter(run.hosts_done)} of #{hosts} made", removed ] if run.hosts_online.nil?

    headline = { all: "All #{hosts} stayed online#{data}", fewer: "This server did not keep up with #{hosts}#{data}", unknown: "Limit not found" }.fetch(load_test_outcome(run))
    outcome = load_test_outcome(run)
    [ headline, [ load_test_why(run), (load_test_gave_out(run) if outcome == :fewer), removed ].compact.join(" ") ]
  end

  # What a finished test says of the server.
  def load_test_outcome(run)
    if run.kept_all? then :all
    elsif run.as_asked? && run.not_kept_up? then :fewer
    else :unknown
    end
  end

  # The sentence under the headline.
  def load_test_why(run)
    online = "#{pluralize(number_with_delimiter(run.hosts_online), 'host')} #{run.hosts_online == 1 ? 'was' : 'were'} online"
    if !run.as_asked? then "#{online} when it stopped."
    elsif run.kept_all? then "Its limit is higher."
    elsif run.own_limit && !run.not_kept_up? then OWN_LIMIT
    elsif run.not_kept_up? && run.hosts_online < run.hosts then load_test_most(run)
    elsif run.all_online_at.nil? then "The test ended before every host was online. #{online}."
    elsif run.lowest_online < run.hosts then "At the least, #{number_with_delimiter(run.lowest_online)} were online."
    elsif run.not_kept_up? then "They stayed online, but not every request was answered in time."
    else "The test ended before it had measured for #{LoadTestRun::HOLD.in_minutes.to_i} minutes with every host online."
    end
  end

  # How many hosts it kept, when it did not keep all.
  def load_test_most(run)
    most = [ run.highest_online.to_i, run.hosts_online ].max
    return "At the most, #{number_with_delimiter(most)} were online." if most == run.hosts_online

    "At the most, #{number_with_delimiter(most)} were online, and #{number_with_delimiter(run.hosts_online)} at the end."
  end

  # What was busy all the time when the server fell behind, if that was seen.
  def load_test_gave_out(run)
    case run.gave_out
    when "web"
      processes = run.sizing["web_processes"].to_i
      processes > 1 ? "Its #{processes} web processes were busy all the time." : "Its web process was busy all the time."
    when "cores" then "All processor cores that a test may use were busy."
    end
  end

  # How long the server took after all hosts came at once, or why that is not known.
  def load_test_catch_up(run)
    seconds = run.caught_up_seconds
    if seconds.nil? && run.not_kept_up? then "Not before the test ended"
    elsif seconds.nil? then run.overdue? ? "Not known" : "Not known: the test ended too early"
    elsif seconds < 120 then pluralize(seconds, "second")
    else "#{number_with_precision(seconds / 60.0, precision: 1, strip_insignificant_zeros: true)} minutes"
    end
  end

  # In the list of tests.
  def load_test_kept(run)
    return "Stayed offline" if run.offline?
    return "None" if run.hosts_online.nil?

    hosts = number_with_delimiter(run.hosts)
    { all: "#{hosts} (all)", fewer: "Fewer than #{hosts}", unknown: "Not found" }.fetch(load_test_outcome(run))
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

  # What is left of the set-up, from how long the hosts made so far took.
  def load_test_time_left(run, check_in)
    done, took = check_in.report.values_at("hosts_done", "hosts_seconds").map(&:to_i)
    return "Making the first hosts" if done.zero? || took.zero?

    seconds = took.fdiv(done) * (run.hosts - done)
    seconds < 60 ? "Less than a minute left" : "#{load_test_about(seconds).upcase_first} left"
  end

  def load_test_minutes(minutes) = pluralize(minutes / 60, "hour")
end
