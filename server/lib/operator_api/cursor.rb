module OperatorApi
  # The opaque position in an operator API list (API-FINDINGS #553, ADR 0041): base64url of a small JSON object. It names the
  # request it belongs to by a digest of its path and filters, so one used with other filters is refused instead of
  # skipping what the first ones left out. It is not signed: it holds a position and nothing else, every value is checked,
  # and a made-up one only starts somewhere else in what the credential can read anyway.
  module Cursor
    MAX = 512
    INTEGER = (0..(2**63 - 1))

    module_function

    # kind: "page" or "changes". values: whole numbers and short texts by one-letter names.
    def encode(kind, request, values) = Base64.urlsafe_encode64(JSON.generate({ "v" => 1, "k" => kind, "r" => digest(request) }.merge(values.stringify_keys).compact), padding: false)

    # The values of a cursor of this kind for this request, or AgentApi::ValidationFailed. shape: { name => :integer or
    # :text }, "?" after an optional one's name.
    def decode(text, kind, request, shape, parameter:)
      raise AgentApi::ValidationFailed.new("#{parameter} must be a value this API returned.") unless text.is_a?(String) && text.length.between?(1, MAX)

      data = JSON.parse(Base64.urlsafe_decode64(text), max_nesting: 1)
      valid = data.is_a?(Hash) && data["v"] == 1 && data["k"] == kind && (data.keys - %w[v k r] - shape.keys.map { |name| name.delete("?") }).empty? &&
              shape.all? { |name, type| valid?(data[name.delete("?")], type) || (name.end_with?("?") && !data.key?(name.delete("?"))) }
      raise AgentApi::ValidationFailed.new("#{parameter} must be a value this API returned.") unless valid
      raise AgentApi::ValidationFailed.new("#{parameter} belongs to a request with another path or other filters. Send the same ones, or start again without it.") unless data["r"] == digest(request)

      data.except("v", "k", "r")
    rescue JSON::ParserError, ArgumentError, EncodingError
      raise AgentApi::ValidationFailed.new("#{parameter} must be a value this API returned.")
    end

    def digest(request) = OpenSSL::Digest::SHA256.hexdigest(JSON.generate(request)).first(16)

    def valid?(value, type)
      type == :integer ? value.is_a?(Integer) && INTEGER.cover?(value) : value.is_a?(String) && value.length <= 256 && !value.match?(/[[:cntrl:]]/)
    end
    private_class_method :digest, :valid?
  end
end
