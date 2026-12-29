module LoadTest
  # What the load test's container may send with a check-in (lib/load_test/supervisor.rb). Everything else is refused: the
  # container is trusted with nothing, so it can choose no text that the dashboard shows.
  module CheckInReport
    # Why the container itself ends a test. The app has reasons of its own (Exchange, LoadTestsController).
    # setup_time is from before a set-up could take as long as it needs.
    REASONS = %w[unanswered slow disk disk_used disk_slow memory process setup_time setup_stuck time interrupted].freeze
    FIGURES = %w[disk disk_used memory setup_time setup_stuck time].freeze # the page shows one
    WHOLE = { "type" => "integer", "minimum" => 0, "maximum" => 2**53 }.freeze
    SMALL = { "type" => "integer", "minimum" => 0, "maximum" => 2**31 - 1 }.freeze
    CORES = { "type" => "integer", "minimum" => 1, "maximum" => 4096 }.freeze
    A_SECOND = { "type" => "number", "minimum" => 0, "maximum" => 1_000_000 }.freeze
    AGENTS = %w[requests_due requests_answered own_limit behind agents_seconds].freeze
    BYTES = %w[memory_bytes memory_free_bytes disk_bytes disk_free_bytes deploy_memory_bytes limit_bytes].freeze
    SCHEMA = JSONSchemer.schema({
      "type" => "object",
      "additionalProperties" => false,
      "required" => %w[state instance boot cores deploy_cores] + BYTES,
      "properties" => {
        # network: it found one, so it runs nothing. leftover: a test's folder could not be deleted yet.
        "state" => { "enum" => %w[ready network leftover setting_up running] },
        "instance" => { "type" => "string", "pattern" => "\\A[0-9A-Za-z_.-]{1,64}\\z" },
        "boot" => { "type" => "string", "pattern" => "\\A[0-9a-f]{16}\\z" }, # new whenever the supervisor starts
        "cores" => CORES, "deploy_cores" => CORES,
        **BYTES.index_with(WHOLE),
        "answer_ms" => SMALL, "left_bytes" => WHOLE,
        "run" => WHOLE, "hosts_done" => SMALL, "hosts_seconds" => SMALL, "disk_used_bytes" => WHOLE,
        "hosts_online" => SMALL, "requests_due" => A_SECOND, "requests_answered" => A_SECOND, "response_ms" => SMALL, "agents_seconds" => SMALL, "late_seconds" => SMALL, "busy" => { "enum" => %w[web cores] }, "own_limit" => { "type" => "boolean" }, "behind" => { "type" => "boolean" },
        "ended" => {
          "type" => "object",
          "additionalProperties" => false,
          "required" => %w[run reason at],
          "properties" => { "run" => WHOLE, "reason" => { "enum" => REASONS + %w[operator hosts_offline] + RealServer::CHECKS.keys }, "at" => SMALL,
                            "figure" => WHOLE, "hosts_done" => SMALL, "disk_used_bytes" => WHOLE },
          "if" => { "properties" => { "reason" => { "enum" => FIGURES } } },
          "then" => { "required" => [ "figure" ] }
        }
      },
      # The agents' figures come together. The response time is left out when nothing was answered, and the end of the last
      # late request when there was none.
      "dependentRequired" => AGENTS.index_with { |name| AGENTS - [ name ] }.merge("response_ms" => AGENTS, "late_seconds" => AGENTS),
      # So do a test's own.
      "if" => { "required" => [ "run" ] },
      "then" => { "required" => %w[hosts_done disk_used_bytes], "properties" => { "state" => { "enum" => %w[setting_up running] } } },
      "else" => { "properties" => { "state" => { "enum" => %w[ready network leftover] } } }
    })

    # The report in a request's body, or nil when it is not one.
    def self.parse(body)
      report = JSON.parse(body)
      report if SCHEMA.valid?(report)
    rescue JSON::ParserError
      nil
    end
  end
end
