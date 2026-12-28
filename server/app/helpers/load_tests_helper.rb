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
