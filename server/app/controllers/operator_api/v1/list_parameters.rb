module OperatorApi
  module V1
    # The query parameters of the reads that answer in pages (API-FINDINGS #553, ADR 0041): anything the endpoint does not take is
    # refused (422, as an unknown field on a write), and every value is checked before any query (400), so a typo never
    # reads as "nothing found".
    module ListParameters
      DEFAULT_LIMIT = 100
      MAX_LIMIT = 500
      # A binary package or source name, as dpkg allows and the agent API stores: printable, no spaces.
      PACKAGE = /\A[[:graph:]]{1,128}\z/

      private

      # The query's parameters, all of them among names and each a text.
      def list_query(*names)
        query = request.query_parameters
        unknown = query.keys - names
        raise OperatorApi::InvalidRequest.new("Unknown query parameter: #{unknown.first.to_s.gsub(/[[:cntrl:]]/, '').truncate(64)}.") if unknown.any?

        query.each { |name, value| invalid!("#{name} must be one value.") unless value.is_a?(String) }
        query
      end

      def limit_parameter(query)
        return DEFAULT_LIMIT unless query.key?("limit")

        limit = query["limit"].match?(/\A\d{1,3}\z/) ? query["limit"].to_i : 0
        limit.between?(1, MAX_LIMIT) ? limit : invalid!("limit must be a whole number from 1 to #{MAX_LIMIT}.")
      end

      def choice(query, name, values)
        value = query[name]
        value.nil? || values.include?(value) ? value : invalid!("#{name} must be #{values.to_sentence(two_words_connector: ' or ', last_word_connector: ' or ')}.")
      end

      def flag(query, name) = { nil => nil, "true" => true, "false" => false }.fetch(query[name]) { invalid!("#{name} must be true or false.") }

      def package_parameter(query, name = "package")
        query[name].nil? || query[name].match?(PACKAGE) ? query[name] : invalid!("#{name} must be a package name.")
      end

      def day_parameter(query, name)
        return unless query.key?(name)

        query[name].match?(/\A\d{4}-\d\d-\d\d\z/) ? Date.iso8601(query[name]) : invalid!("#{name} must be a day such as 2026-12-01.")
      rescue Date::Error
        invalid!("#{name} is not a day of the calendar.")
      end

      def cve_parameter(value) = FleetCve.normalize(value) || invalid!("A CVE id looks like CVE-2026-1234.")

      def invalid!(message) = raise(AgentApi::ValidationFailed.new(message))
    end
  end
end
