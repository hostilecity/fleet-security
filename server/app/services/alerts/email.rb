require "net/smtp"

module Alerts
  # Sends one alert as an email (FR-6.5, ADR 0050), through the mail server that is set in the environment and no other: it is
  # never looked up from the recipient's address.
  #
  # - The mail server is held to the webhook's rules: its name is looked up once a try, every address is judged by AddressGuard,
  #   and the connection is made to one of those, while TLS checks the certificate against the name. DEADLINE for the whole try,
  #   at most READ_LIMIT of its answers.
  # - TLS is required (STARTTLS, or from the start) unless FLEET_SMTP_TLS is off, and then no password is sent.
  # - The text is quoted-printable and the subject is encoded unless it is plain words, so nothing in a name can end a line, add a
  #   header, or end the message. Text only, no HTML.
  # - "Delivered" means that the mail server took it, which is all it can say. The Message-ID is the delivery's id on every try.
  # - An error names what happened and the reply's code, never the password or what the mail server wrote.
  module Email
    DEADLINE = Webhook::DEADLINE
    CONNECT_TIMEOUT = Webhook::CONNECT_TIMEOUT
    READ_LIMIT = Webhook::READ_LIMIT
    PORTS = { "starttls" => 587, "tls" => 465, "off" => 25 }.freeze
    ADDRESS_MAX = 254
    # One plain mail address: no name, no list, no quoting, nothing that means something in SMTP.
    ADDRESS = /\A(?=.{1,#{ADDRESS_MAX}}\z)[a-z0-9_][a-z0-9.!\#$%&'*+\/=?^_`{|}~-]{0,63}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i
    PLAIN_SUBJECT = /\A[A-Za-z0-9 .,:()-]{1,60}\z/
    WORD = 42 # bytes of UTF-8 in one encoded word, so that it stays under its 75 characters

    # The mail server, from the environment.
    Settings = Data.define(:host, :port, :tls, :username, :password, :from) do
      # nil without FLEET_SMTP_HOST. A malformed value raises, naming the setting, never the value of the password.
      def self.from_env(env)
        host = env["FLEET_SMTP_HOST"].presence or return
        raise "FLEET_SMTP_HOST must be a host name or an address, without a port" unless host.match?(/\A[A-Za-z0-9.-]{1,253}\z/) || host.match?(Resolv::IPv6::Regex)

        tls = env["FLEET_SMTP_TLS"].presence || "starttls"
        raise "FLEET_SMTP_TLS must be starttls, tls or off (got #{tls.inspect})" unless PORTS.key?(tls)

        port = env["FLEET_SMTP_PORT"].present? ? Integer(env["FLEET_SMTP_PORT"], 10, exception: false) : PORTS.fetch(tls)
        raise "FLEET_SMTP_PORT must be between 1 and 65535" unless port&.between?(1, 65_535)

        username, password, from = env.values_at("FLEET_SMTP_USERNAME", "FLEET_SMTP_PASSWORD", "FLEET_SMTP_FROM").map(&:presence)
        raise "FLEET_SMTP_FROM must be one plain email address" unless from.to_s.match?(ADDRESS)
        raise "FLEET_SMTP_USERNAME and FLEET_SMTP_PASSWORD must be set together" unless username.nil? == password.nil?
        raise "FLEET_SMTP_PASSWORD is not sent without encryption: leave it out, or do not set FLEET_SMTP_TLS to off" if password && tls == "off"

        new(host:, port:, tls:, username:, password:, from:)
      end

      def inspect = "#<Alerts::Email::Settings #{host}:#{port} #{tls} [FILTERED]>"
      alias_method :to_s, :inspect
    end

    # Net::SMTP reads a reply for as long as it goes on. This one stops at READ_LIMIT.
    class LimitedIO < Net::InternetMessageIO
      private

      def rbuf_fill
        before = rbuf_size
        super
        @total = @total.to_i + rbuf_size - before
        raise Net::ReadLimitExceeded, "more than #{READ_LIMIT} bytes" if @total > READ_LIMIT
      end
    end

    class Connection < Net::SMTP
      # Closes the connection as it is, without a word: nothing here waits for the other side, whatever state it is in.
      def abandon
        @tcp&.close
        @started = false
      end

      # Whether the message itself was sent, at least in part.
      def message_sent? = @message_sent == true

      private

      # The mail server's word to go on with the message.
      def check_continue(response) = super.tap { @message_sent = true }

      def tcp_socket(address, port) = @tcp = super

      def new_internet_message_io(io) = LimitedIO.new(io, read_timeout: @read_timeout)
    end

    module_function

    def configured? = !Alerts.config.smtp.nil?

    # Sends it and returns a Webhook::Result; raises nothing the network, the name, or the mail server causes.
    def post(to:, uid:, message:, at:)
      settings = Alerts.config.smtp or return Webhook.failure("no mail server is set up")
      code = nil
      offered = nil
      Timeout.timeout(DEADLINE, Webhook::DeadlineExceeded) do
        connected(settings, AddressGuard.resolve(settings.host)) do |smtp|
          offered = smtp
          code = smtp.send_message(source(settings, to:, uid:, message:, at:), settings.from, to).status.to_i
          smtp.finish # it says goodbye only to a server that took the message, and within the same time
        end
      end
      taken(code)
    rescue AddressGuard::Refused, AddressGuard::Unresolved => e
      Webhook.failure(e.message)
    rescue StandardError => e
      code ? taken(code) : failed(e, offered) # once it was taken, nothing changes that
    end

    # The message as it is sent.
    def source(settings, to:, uid:, message:, at:)
      server = Alerts.dashboard.fetch(:host)
      head = { "From" => "Fleet Security <#{settings.from}>", "To" => "<#{to}>", "Subject" => subject("Fleet Security: #{Words.title(message)}"), "Date" => at.utc.rfc2822,
               "Message-ID" => "<#{uid}@#{server}>", "Auto-Submitted" => "auto-generated", "MIME-Version" => "1.0", "Content-Type" => "text/plain; charset=UTF-8",
               "Content-Transfer-Encoding" => "quoted-printable" }
      "#{head.map { |name, value| "#{name}: #{value}\n" }.join}\n#{[ "#{Words.text(message)}\n" ].pack('M')}".gsub("\n", "\r\n")
    end

    # Encoded words of whole characters, one a line, unless it is plain.
    def subject(text)
      return text if text.match?(PLAIN_SUBJECT)

      words = text.each_char.each_with_object([ +"" ]) { |char, all| (all.last.bytesize + char.bytesize > WORD ? all << +"" : all).last << char }
      words.map { |word| "=?UTF-8?B?#{[ word ].pack('m0')}?=" }.join("\n ")
    end

    # Signs in on the first address that answers, and yields the connection. What goes wrong at any step, the end of the time
    # included, closes it at once: a goodbye would wait for an answer outside the time.
    def connected(settings, addresses)
      smtp = nil
      addresses.each_with_index do |address, index|
        smtp = connection(settings, address)
        smtp.start(helo: Alerts.dashboard.fetch(:host))
        break
      rescue *Webhook::CONNECT_ERRORS
        raise if index == addresses.size - 1
      end
      smtp.authenticate(settings.username, settings.password, smtp.capable_login_auth? && !smtp.capable_plain_auth? ? :login : :plain) if settings.password
      yield smtp
    ensure
      smtp&.abandon
    end

    def connection(settings, address)
      Connection.new(address, settings.port, tls: settings.tls == "tls", starttls: settings.tls == "starttls" && :always, tls_hostname: settings.host,
                                             ssl_context_params: { verify_mode: OpenSSL::SSL::VERIFY_PEER, cert_store: Webhook.authorities }).tap do |smtp|
        smtp.open_timeout = CONNECT_TIMEOUT
        smtp.read_timeout = DEADLINE
      end
    end

    def taken(code) = Webhook::Result.new(code:, error: nil, unreachable: false)

    # offered: the connection once the message was on its way, so a refusal is about it or its recipient.
    def failed(error, offered)
      maybe = offered ? offered.message_sent? : false
      offered = !offered.nil?
      case error
      when Net::SMTPUnsupportedCommand then Webhook.failure("the mail server offers no encryption (STARTTLS)")
      when Net::SMTPAuthenticationError then refused("the mail server did not accept the sign-in", error, offered)
      when Net::SMTPServerBusy then refused("the mail server asked to try again later", error, offered)
      when Net::SMTPSyntaxError, Net::SMTPFatalError then refused("the mail server refused #{offered ? 'the message' : 'the connection'}", error, offered, final: offered)
      when Net::OpenTimeout then Webhook.failure("could not connect in time")
      when Webhook::DeadlineExceeded, Timeout::Error then Webhook.failure("no answer within #{DEADLINE} seconds", maybe:)
      when OpenSSL::SSL::SSLError then Webhook.failure("TLS failed: #{error.message[/certificate verify failed \([^)]*\)/] || error.class.name.demodulize}", maybe:)
      when SystemCallError, SocketError, IOError, Net::ProtocolError then Webhook.failure("the connection failed (#{error.class.name.demodulize})", maybe:)
      else raise error
      end
    end

    def refused(what, error, offered, final: false)
      code = error.response&.status.to_s[/\A[45]\d\d\z/]
      Webhook::Result.new(code: code&.to_i, error: [ what, ("(#{code})" if code) ].compact.join(" "), unreachable: !final, down: !offered, final:)
    end

    private_class_method :source, :subject, :connected, :connection, :taken, :failed, :refused
  end
end
