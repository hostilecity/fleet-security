module LoadTest
  # What the load test's container may send with a check-in (lib/load_test/supervisor.rb). Everything else is refused: the
  # container is trusted with nothing, so it can choose no text that the dashboard shows.
  module CheckInReport
    BYTES = { "type" => "integer", "minimum" => 0, "maximum" => 2**53 }.freeze
    SCHEMA = JSONSchemer.schema({
      "type" => "object",
      "additionalProperties" => false,
      "required" => %w[state cores memory_bytes memory_free_bytes disk_bytes disk_free_bytes],
      "properties" => {
        "state" => { "enum" => %w[ready network] }, # network: it found one, so it runs nothing
        "cores" => { "type" => "integer", "minimum" => 1, "maximum" => 4096 },
        "memory_bytes" => BYTES, "memory_free_bytes" => BYTES, "disk_bytes" => BYTES, "disk_free_bytes" => BYTES
      }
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
