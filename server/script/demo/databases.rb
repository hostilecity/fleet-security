require "ipaddr"
require "uri"

module FleetDemo
  class Refused < StandardError; end

  # The four databases of a demo, and the checks that keep it away from any other (review of #612). bin/demo makes them afresh, which drops them,
  # so everything here fails before anything is dropped. Plain Ruby: bin/demo uses it before Rails is loaded.
  #
  # - urls: their addresses on the server of the developer's DATABASE_URL. An address that names a database, a host or a service in its query
  #   string is refused where Rails or libpq would let that win over what is checked here.
  # - check!: every database Rails would use, as Rails itself resolves it (FleetDemo::Server, at each boot of a demo, before any task).
  # - The server must be this machine: a socket or a loopback address. `remote` (bin/demo --remote) allows another.
  module Databases
    SUFFIXES = { "primary" => "", "cache" => "_cache", "queue" => "_queue", "cable" => "_cable" }.freeze
    NAME = /\A(?=(?:.*_)?demo(?:_|\z))[a-z0-9_]{1,50}\z/
    # Query parameters that name another database or server than the address itself.
    DATABASE_PARAMETERS = %w[database dbname service servicefile].freeze
    LOOPBACK = [ IPAddr.new("127.0.0.0/8"), IPAddr.new("::1/128") ].freeze

    module_function

    # { "DATABASE_URL" => ..., "CACHE_DATABASE_URL" => ... } for a demo called name. given: the developer's own DATABASE_URL, or nil.
    def urls(name, given: nil, remote: false, env: ENV)
      raise Refused, "FLEET_DEMO_DATABASE must hold the word demo, such as cmdb_demo_2 (got #{name})." unless name.match?(NAME)

      uri = parse(given.to_s.empty? ? "postgresql:///" : given)
      check_server!([ *hosts(uri), *URI.decode_www_form(uri.query.to_s).filter_map { |key, value| value if %w[host hostaddr].include?(key) } ], remote:, env:)
      SUFFIXES.to_h { |config, suffix| [ config == "primary" ? "DATABASE_URL" : "#{config.upcase}_DATABASE_URL", uri.dup.tap { |url| url.path = "/#{name}#{suffix}" }.to_s ] }
    end

    # configurations: { "primary" => { database:, host:, ... } } as Rails resolved them.
    def check!(configurations, name:, remote: false, env: ENV)
      raise Refused, "#{name.inspect} is not the name of a demo: start it with bin/demo." unless name.to_s.match?(NAME)

      expected = SUFFIXES.transform_values { |suffix| "#{name}#{suffix}" }
      actual = configurations.transform_values { |configuration| configuration[:database].to_s }
      raise Refused, "the demo uses only #{expected.values.join(', ')}, but this server is set to #{actual.values.join(', ')}: start it with bin/demo." unless actual == expected

      configurations.each_value do |configuration|
        named = (DATABASE_PARAMETERS - %w[database]) & configuration.keys.map(&:to_s)
        raise Refused, "a database setting has #{named.join(', ')}, which can name another database." if named.any?

        check_server!(configuration.values_at(:host, :hostaddr).compact, remote:, env:)
      end
    end

    # What the server is called, for the terminal.
    def server(url, env: ENV)
      uri = parse(url)
      host = URI.decode_www_form(uri.query.to_s).to_h["host"] || hosts(uri).first.to_s
      host = env["PGHOST"].to_s if host.empty?
      host.empty? || host.start_with?("/") ? "this machine's PostgreSQL" : "PostgreSQL on #{host}"
    end

    def parse(text)
      uri = URI.parse(text)
      raise Refused, "DATABASE_URL must start with postgresql:// for the demo." unless %w[postgres postgresql].include?(uri.scheme) && uri.opaque.nil?

      named = URI.decode_www_form(uri.query.to_s).map(&:first) & DATABASE_PARAMETERS
      raise Refused, "DATABASE_URL has #{named.join(', ')} after its ?, which can name another database than the demo's. Leave it out." if named.any?

      uri
    rescue URI::InvalidURIError, ArgumentError
      raise Refused, "DATABASE_URL is not an address the demo can read."
    end

    def hosts(uri) = [ uri.host ].compact.reject(&:empty?).map { |host| URI.decode_uri_component(host) } # a socket's folder is written %2Fvar%2Frun

    # named: the hosts an address gives. libpq's own variables count when it gives none.
    def check_server!(named, remote:, env:)
      raise Refused, "PGSERVICE is set, so the demo cannot tell which server it would use. Unset it." unless env["PGSERVICE"].to_s.empty?
      return if remote

      named = env.values_at("PGHOST", "PGHOSTADDR").compact if named.empty?
      named += [ env["PGHOSTADDR"] ].compact
      other = named.flat_map { |host| host.to_s.split(",") }.reject { |host| local?(host) }
      raise Refused, "the demo would be made on #{other.uniq.join(', ')}, which is not this machine. If you mean that, add --remote." if other.any?
    end

    # A socket's folder, or this machine by name or address. A name that only resolves to it does not count.
    def local?(host)
      host = host.delete_prefix("[").delete_suffix("]")
      return true if host.empty? || host.start_with?("/", "@") || host == "localhost"

      LOOPBACK.any? { |range| range.include?(IPAddr.new(host)) }
    rescue IPAddr::Error
      false
    end

    private_class_method :parse, :hosts, :check_server!, :local?
  end
end
