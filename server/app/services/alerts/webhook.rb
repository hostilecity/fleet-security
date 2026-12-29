module Alerts
  # Sends one alert over HTTP: signed to a webhook (FR-6.5, ADR 0042; docs/api/alerts/README.md is the receiver's side), or
  # without a signature to a chat's webhook, which takes none (ADR 0050). Everything below holds for both.
  #
  # - The signature is HMAC-SHA256 with the destination's secret over "<timestamp>.<body>", the time being this try's, so a
  #   receiver can refuse an old one that is played back.
  # - It connects only to an address AddressGuard has just allowed: the name is looked up once and the connection is made to
  #   that address, while TLS still checks the certificate against the name. No redirect is followed, and no proxy from the
  #   environment is used, since a proxy would look the name up itself.
  # - The whole try takes at most DEADLINE, and at most READ_LIMIT of the answer's body is read, and thrown away.
  # - Only a 2xx answer counts, and it counts once its status has arrived, whatever becomes of its body. An error names what happened, never the URL or what was answered.
  module Webhook
    DEADLINE = 10
    CONNECT_TIMEOUT = 4
    READ_LIMIT = 64.kilobytes
    URL_MAX = 2_048

    class InvalidUrl < StandardError; end
    class DeadlineExceeded < StandardError; end

    # code: the HTTP status, or nil without an answer. error: nil when it was delivered. unreachable: the destination takes
    # nothing now (no answer, or it asked to wait), so its other deliveries can wait too. down: that holds for the whole server
    # behind it (no answer, no connection, a mail server that refuses before it has heard of the message), so for every
    # destination there. rest: the seconds it asked to be left
    # alone, or nil. final: it refused this message for good, so there is no use in trying again.
    Result = Data.define(:code, :error, :unreachable, :down, :rest, :final) do
      def initialize(code:, error:, unreachable:, down: false, rest: nil, final: false) = super

      def delivered? = error.nil?
    end

    # Ends an error where the message was sent and no answer came: the receiver may have taken it all the same.
    MAYBE = "; it may still have arrived".freeze

    CONNECT_ERRORS = [ SystemCallError, Net::OpenTimeout, SocketError ].freeze

    module_function

    # The URL as a URI, or InvalidUrl saying what is wrong with it.
    def parse(url)
      uri = URI.parse(url.to_s.strip)
      raise InvalidUrl, "the URL must start with https://" unless uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && Alerts.config.allow_http)
      raise InvalidUrl, "the URL has no host" if uri.hostname.blank?
      raise InvalidUrl, "the URL's port must be between 1 and 65535" unless uri.port.between?(1, 65_535)
      raise InvalidUrl, "the URL must not hold a user name or password" if uri.userinfo
      raise InvalidUrl, "the URL must not have a # part" if uri.fragment
      raise InvalidUrl, "the URL is longer than #{URL_MAX} characters" if uri.to_s.length > URL_MAX

      uri
    rescue URI::Error
      raise InvalidUrl, "the URL cannot be read"
    end

    # The host and port, the part of a URL that is shown.
    def address(uri) = "#{uri.host}:#{uri.port}"

    def signature(secret, timestamp, body) = "v1=#{OpenSSL::HMAC.hexdigest('SHA256', secret, "#{timestamp}.#{body}")}"

    # Sends the body and returns a Result; raises nothing the network, the name, or the receiver causes. secret: nil sends it
    # unsigned, with none of the headers of a delivery.
    def post(url:, body:, secret: nil, uid: nil, kind: nil, now: Time.current)
      code = rest = nil
      sent = false
      uri = parse(url)
      request = Net::HTTP::Post.new(uri, "Content-Type" => "application/json", "User-Agent" => "Fleet-Security-Alerts/1", **(secret ? signed(secret, uid, kind, body, now) : {}))
      request["Accept-Encoding"] = "identity"
      request.body = body
      Timeout.timeout(DEADLINE, DeadlineExceeded) { deliver(uri, request, AddressGuard.resolve(uri.hostname), -> { sent = true }) { |status, wait| code, rest = status, wait } }
      result(code, rest)
    rescue InvalidUrl, AddressGuard::Refused, AddressGuard::Unresolved => e
      failure(e.message)
    rescue Net::OpenTimeout
      failure("could not connect in time")
    rescue DeadlineExceeded, Timeout::Error
      code ? result(code, rest) : failure("no answer within #{DEADLINE} seconds", maybe: sent)
    rescue OpenSSL::SSL::SSLError => e
      certificate = e.message[/certificate verify failed \([^)]*\)/] # found before anything is sent
      code ? result(code, rest) : failure("TLS failed: #{certificate || e.class.name.demodulize}", maybe: sent && !certificate)
    rescue SystemCallError, SocketError, IOError, Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError, Net::ProtocolError => e
      code ? result(code, rest) : failure("the connection failed (#{e.class.name.demodulize})", maybe: sent && !e.is_a?(Errno::ECONNREFUSED))
    end

    def signed(secret, uid, kind, body, now)
      timestamp = now.to_i.to_s
      { "X-Fleet-Delivery" => uid, "X-Fleet-Event" => kind, "X-Fleet-Timestamp" => timestamp, "X-Fleet-Signature" => signature(secret, timestamp, body) }
    end

    # Connects to the first address that answers, sends the request once (sending is called just before), and yields the answer's status and Retry-After as
    # they arrive.
    def deliver(uri, request, addresses, sending)
      connected(uri, addresses) do |http|
        sending.call
        catch(:enough) do
          http.request(request) do |response|
            yield response.code.to_i, response["Retry-After"]
            read = 0
            response.read_body { |chunk| (read += chunk.bytesize) >= READ_LIMIT && throw(:enough) }
          end
        end
      end
    end

    def connected(uri, addresses)
      http = nil
      addresses.each_with_index do |address, index|
        http = connection(uri, address)
        http.start
        break
      rescue *CONNECT_ERRORS
        raise if index == addresses.size - 1
      end
      yield http
    ensure
      http.finish if http&.started?
    end

    def connection(uri, address)
      http = Net::HTTP.new(uri.hostname, uri.port, nil) # nil: no proxy, whatever the environment says
      http.ipaddr = address # the address checked is the address connected to
      http.max_retries = 0
      http.open_timeout = CONNECT_TIMEOUT
      http.ssl_timeout = CONNECT_TIMEOUT
      http.read_timeout = http.write_timeout = DEADLINE
      return http unless uri.is_a?(URI::HTTPS)

      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      http.cert_store = authorities
      http
    end

    # Who may sign a receiver's certificate: the system's authorities, and the one of FLEET_ALERTS_CA_FILE.
    def authorities
      OpenSSL::X509::Store.new.tap do |store|
        store.set_default_paths
        store.add_file(Alerts.config.ca_file) if Alerts.config.ca_file
      end
    end

    def result(code, rest = nil)
      return Result.new(code:, error: nil, unreachable: false) if code.between?(200, 299)

      error = code.between?(300, 399) ? "HTTP #{code}: redirects are not followed" : "HTTP #{code}"
      busy = [ 429, 503 ].include?(code)
      Result.new(code:, error:, unreachable: busy, rest: (seconds(rest) if busy))
    end

    # Retry-After in seconds; its other form, a date, is not used by the chats, and is left out.
    def seconds(text) = (text.to_i if text.to_s.match?(/\A\d{1,9}\z/))

    def failure(error, maybe: false) = Result.new(code: nil, error: "#{error.truncate(250)}#{MAYBE if maybe}", unreachable: true, down: true)

    private_class_method :signed, :deliver, :connected, :connection, :result, :seconds
  end
end
