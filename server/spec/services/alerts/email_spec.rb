require "rails_helper"

# Email through the operator's mail server (ALERT-CHANNELS #549, ADR 0050), against a real SMTP server on a loopback port: the
# guard is told to allow it, except where the guard is what is tested.
RSpec.describe Alerts::Email do
  let(:message) { JSON.parse(Rails.root.join("../docs/api/alerts/examples/host.offline.json").read) }
  let(:tls) { "starttls" }
  let(:password) { "t0psecret" }
  let(:host) { "mail.example.lan" }
  let(:settings) { described_class::Settings.new(host:, port: tcp.addr[1], tls:, username: password && "fleet", password:, from: "fleet@example.com") }
  let(:tcp) { TCPServer.new("127.0.0.1", 0) }
  let(:heard) { Queue.new }
  let(:key) { OpenSSL::PKey::EC.generate("prime256v1") }
  let(:certificate) do
    OpenSSL::X509::Certificate.new.tap do |cert|
      cert.version = 2
      cert.serial = 1
      cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=mail.example.lan")
      cert.public_key = key
      cert.not_before = 1.hour.ago
      cert.not_after = 1.hour.from_now
      extensions = OpenSSL::X509::ExtensionFactory.new(cert, cert)
      cert.add_extension(extensions.create_extension("subjectAltName", "DNS:mail.example.lan"))
      cert.add_extension(extensions.create_extension("basicConstraints", "CA:TRUE", true))
      cert.sign(key, "SHA256")
    end
  end
  let(:ca_file) { Tempfile.create("alerts-mail-ca").tap { |file| file.write(certificate.to_pem) && file.close } }

  before do
    resolve_alert_hosts_to("127.0.0.1")
    allow(Alerts::AddressGuard).to receive(:refusal).and_return(nil)
    allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[smtp: settings, ca_file: ca_file.path])
  end

  after do
    @server&.kill
    tcp.close
    File.unlink(ca_file.path)
  end

  def post = described_class.post(to: "ops@example.com", uid: "u-1", message:, at: Time.current)

  # Answers as a mail server does. answers: { "RCPT" => "550 No such user" } in place of its usual ones; one that can be called takes the
  # connection over ("TLS": after STARTTLS was accepted).
  def serve(answers = {}, offers: %w[STARTTLS AUTH\ PLAIN], greeting: "220 hello")
    context = OpenSSL::SSL::SSLContext.new
    context.cert = certificate
    context.key = key
    secure = ->(socket) { OpenSSL::SSL::SSLSocket.new(socket, context).tap { |ssl| ssl.sync_close = true }.accept }
    @server = Thread.new do
      loop do
        socket = tcp.accept
        socket = secure.(socket) if tls == "tls"
        talk(socket, answers, offers, greeting, secure)
      rescue OpenSSL::SSL::SSLError, SystemCallError, IOError
        next
      ensure
        socket&.close
      end
    end
  end

  def talk(socket, answers, offers, greeting, secure)
    return greeting.call(socket) if greeting.respond_to?(:call)

    socket.write("#{greeting}\r\n")
    while (line = socket.gets)
      verb = line[/\A\w+/].upcase
      heard << line.chomp
      reply = answers[verb]
      return reply.call(socket) if reply.respond_to?(:call)

      socket.write("#{reply}\r\n") if reply
      case verb
      when "EHLO" then socket.write("250-hello\r\n" + offers.map { |offer| "250-#{offer}\r\n" }.join + "250 OK\r\n") unless reply
      when "STARTTLS"
        next if reply

        socket.write("220 go\r\n")
        return answers["TLS"].call(socket) if answers["TLS"]

        socket = secure.(socket)
        offers -= %w[STARTTLS]
      when "DATA"
        next if reply

        socket.write("354 go\r\n")
        mail = +""
        mail << socket.gets until mail.end_with?("\r\n.\r\n")
        heard << mail
        return answers["."].call(socket) if answers["."].respond_to?(:call)

        socket.write("#{answers['.'] || '250 queued as t0psecret'}\r\n")
      when "QUIT" then break socket.write("221 bye\r\n")
      else socket.write("250 OK\r\n") unless reply
      end
    end
  end

  def said = Array.new(heard.size) { heard.pop }

  it "encrypts, checks the certificate against the name, signs in, and hands over one message to one recipient" do
    serve
    expect(post).to have_attributes(code: 250, error: nil, delivered?: true)
    lines = said
    expect(lines.map { |line| line[/\A\w+/] }.first(7)).to eq(%w[EHLO STARTTLS EHLO AUTH MAIL RCPT DATA])
    expect(lines[4..5]).to eq([ "MAIL FROM:<fleet@example.com>", "RCPT TO:<ops@example.com>" ])
    expect(lines[7]).to include("Message-ID: <u-1@fleet.example.lan>", "vm-02 went offline")
    expect(Alerts::AddressGuard).to have_received(:lookup).once # not looked up again to connect
  end

  it "never sends the password or the message where there is no encryption" do
    serve(offers: [ "AUTH PLAIN" ])
    expect(post).to have_attributes(code: nil, error: "the mail server offers no encryption (STARTTLS)")
    expect(said.join).not_to match(/AUTH|MAIL|DATA/)
  end

  it "does not trust a certificate for another name" do
    allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[smtp: settings.with(host: "other.example.lan"), ca_file: ca_file.path])
    serve
    expect(post.error).to start_with("TLS failed")
    expect(said.join).not_to match(/AUTH|MAIL/)
  end

  it "does not trust a certificate no authority signed" do
    allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[smtp: settings, ca_file: nil])
    serve
    expect(post.error).to start_with("TLS failed: certificate verify failed")
  end

  context "with TLS from the start" do
    let(:tls) { "tls" }

    it "sends" do
      serve({ "AUTH" => "334 name", "ZMXLZXQ" => "334 password", "DDBWC2VJCMV0" => "235 welcome" }, offers: [ "AUTH LOGIN" ])
      expect(post).to be_delivered
      expect(said).to include("AUTH LOGIN", "ZmxlZXQ=", "dDBwc2VjcmV0")
    end
  end

  context "without TLS, as set" do
    let(:tls) { "off" }
    let(:password) { nil }

    it "sends in the clear, with no sign-in, also when encryption is offered" do
      serve
      expect(post).to be_delivered
      expect(said.map { |line| line[/\A\w+/] }).not_to include("STARTTLS", "AUTH")
    end
  end

  it "makes no connection to a refused address" do
    allow(Alerts::AddressGuard).to receive(:refusal).and_call_original
    serve
    expect(post).to have_attributes(code: nil, error: /resolves to 127\.0\.0\.1 \(loopback\)/)
    resolve_alert_hosts_to("169.254.169.254")
    expect(post.error).to match(/link-local/)
    expect(heard).to be_empty
  end

  it "tries the name's next address when the first does not answer" do
    serve
    resolve_alert_hosts_to("127.0.0.2", "127.0.0.1")
    expect(post).to be_delivered
    resolve_alert_hosts_to("127.0.0.2")
    expect(post.error).to eq("the connection failed (ECONNREFUSED)")
  end

  it "says what a refusal was about by its code alone, and which are for good" do
    { { "RCPT" => "550 5.1.1 t0psecret unknown" } => [ 550, "the mail server refused the message (550)", false, true ],
      { "." => "554 t0psecret looks like spam" } => [ 554, "the mail server refused the message (554)", false, true ],
      { "RCPT" => "451 t0psecret greylisted" } => [ 451, "the mail server asked to try again later (451)", true, false ],
      { "AUTH" => "535 t0psecret wrong" } => [ 535, "the mail server did not accept the sign-in (535)", true, false ],
      { "MAIL" => "530 sign in first" } => [ 530, "the mail server did not accept the sign-in (530)", true, false ] }.each do |answers, (code, error, unreachable, final)|
      serve(answers)
      expect(post).to have_attributes(code:, error:, unreachable:, final:)
      @server.kill
    end
    serve(greeting: "554 go away")
    expect(post).to have_attributes(error: "the mail server refused the connection (554)", final: false)
  end

  it "takes a message as sent once the mail server took it, whatever becomes of the goodbye" do
    serve({ "QUIT" => "500 what?" })
    expect(post).to have_attributes(code: 250, error: nil)
    @server.kill
    serve({ "RCPT" => "550 no", "QUIT" => "500 what?" })
    expect(post).to have_attributes(code: 550, final: true) # nor does it hide a refusal
  end

  it "gives up on a reply that never ends, by its size and by its time" do
    serve(greeting: Array.new(3_000) { "220-#{'x' * 60}" }.join("\r\n"))
    expect(post.error).to eq("the connection failed (ReadLimitExceeded)")
    @server.kill
    stub_const("Alerts::Email::DEADLINE", 1)
    @server = Thread.new { tcp.accept.then { |socket| loop { socket.write("2") && sleep(0.05) } } }
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    expect(post).to have_attributes(error: "no answer within 1 seconds", unreachable: true)
    expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 4
  end

  # Review of #662: the time also ends a sign-in, and nothing is waited for after it.
  describe "one time for the whole try" do
    silent = ->(_socket) { sleep 10 }
    slow = ->(socket) { loop { socket.write("2") && sleep(0.05) } }

    before { stub_const("Alerts::Email::DEADLINE", 1) }

    def seconds
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      yield
      Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    end

    { "silent" => silent, "slow" => slow }.each do |how, stall|
      %w[greeting EHLO STARTTLS TLS AUTH MAIL RCPT DATA .].each do |step|
        it "ends a try whose mail server is #{how} at #{step}" do
          step == "greeting" ? serve(greeting: stall) : serve({ step => stall })
          result = nil
          expect(seconds { result = post }).to be < 1.7
          expect(result).to have_attributes(code: nil, unreachable: true, down: true, delivered?: false)
          # Only after the message can the mail server have taken it.
          expect(result.error).to eq("no answer within 1 seconds#{'; it may still have arrived' if step == '.'}").or(start_with("TLS failed")) # what is no TLS at all ends sooner
        end
      end

      it "takes a message as sent when the mail server is #{how} at the goodbye" do
        serve({ "QUIT" => stall })
        result = nil
        expect(seconds { result = post }).to be < 1.7
        expect(result).to have_attributes(code: 250, error: nil, down: false)
      end
    end
  end

  it "tells a mail server that takes nothing from one that refuses this message" do
    { { "AUTH" => "535 no" } => true, { "AUTH" => "454 later" } => true, { "RCPT" => "451 later" } => false, { "RCPT" => "550 no" } => false }.each do |answers, down|
      serve(answers)
      expect(post.down).to be(down), answers.to_s
      @server.kill
    end
  end

  it "says that it may have arrived when the connection breaks after the message, not before" do
    serve({ "." => ->(socket) { socket.close } })
    expect(post.error).to match(/\Athe connection failed \(\w+\); it may still have arrived\z/)
    @server.kill
    serve({ "RCPT" => ->(socket) { socket.close } })
    expect(post.error).to match(/\Athe connection failed \(\w+\)\z/)
  end

  it "keeps the password and the mail server's words out of the result and the log" do
    serve({ "AUTH" => "535 t0psecret" })
    destination = AlertDestination.create!(name: "Ops", channel: "email", address: "ops@example.com")
    delivery = nil
    log = captured_log { delivery = Alerts::Deliver.test!(destination) }
    expect(delivery).to have_attributes(state: "failed", error: "the mail server did not accept the sign-in (535)")
    expect([ log, settings.inspect, settings.to_s, "#{settings}" ].join).not_to include("t0psecret")
    expect(log).not_to include("ops@example.com")
  end

  it "says when no connection was made in time, and hides no fault of its own" do
    allow_any_instance_of(described_class::Connection).to receive(:tcp_socket).and_raise(Net::OpenTimeout)
    expect(post).to have_attributes(error: "could not connect in time", unreachable: true)
    allow_any_instance_of(described_class::Connection).to receive(:tcp_socket).and_raise(NoMethodError, "a bug") # Deliver reports it
    expect { post }.to raise_error(NoMethodError)
  end

  it "says so when no mail server is set up any more" do
    allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[smtp: nil])
    expect(post.error).to eq("no mail server is set up")
  end

  it "takes one plain address, and nothing that means more in SMTP or a header" do
    expect([ "ops@example.com", "a.b+c@mail.example.lan", "o'neil@example.com" ]).to all(match(described_class::ADDRESS))
    [ "ops", "ops@example", "a@example.com,b@example.com", "Ops <ops@example.com>", "ops@example.com\r\nBcc: x@example.com", "ops@example.com\n", "ops@exa mple.com", "\"a b\"@example.com", "-f@example.com", "ops@[127.0.0.1]",
      "ops@-example.com", "ü@example.com", "#{'a' * 65}@example.com", "ops@#{'a.' * 130}com" ].each { |text| expect(text).not_to match(described_class::ADDRESS), text }
  end

  describe "its settings" do
    let(:env) { { "FLEET_SMTP_HOST" => "mail.example.com", "FLEET_SMTP_FROM" => "fleet@example.com" } }

    def read(**changes) = described_class::Settings.from_env(env.merge(changes.stringify_keys).compact)

    it "come from the environment, with TLS unless it is turned off" do
      expect(described_class::Settings.from_env({})).to be_nil
      expect(read).to have_attributes(host: "mail.example.com", port: 587, tls: "starttls", username: nil, password: nil)
      expect(read(FLEET_SMTP_TLS: "tls").port).to eq(465)
      expect(read(FLEET_SMTP_TLS: "off", FLEET_SMTP_PORT: "2525")).to have_attributes(port: 2525, tls: "off")
      expect(read(FLEET_SMTP_HOST: "2001:db8::1").host).to eq("2001:db8::1")
    end

    it "stop the server from starting when they are wrong, naming the setting and never the password" do
      { { FLEET_SMTP_HOST: "mail.example.com:587" } => /FLEET_SMTP_HOST/, { FLEET_SMTP_TLS: "maybe" } => /FLEET_SMTP_TLS/, { FLEET_SMTP_PORT: "0" } => /FLEET_SMTP_PORT/, { FLEET_SMTP_PORT: "x" } => /FLEET_SMTP_PORT/,
        { FLEET_SMTP_FROM: nil } => /FLEET_SMTP_FROM/, { FLEET_SMTP_FROM: "a@example.com\nBcc: b@example.com" } => /FLEET_SMTP_FROM/, { FLEET_SMTP_PASSWORD: "t0psecret" } => /together/, { FLEET_SMTP_USERNAME: "fleet" } => /together/,
        { FLEET_SMTP_USERNAME: "fleet", FLEET_SMTP_PASSWORD: "t0psecret", FLEET_SMTP_TLS: "off" } => /not sent without encryption/ }.each do |changes, message|
        expect { read(**changes) }.to raise_error { |error| expect(error.message).to match(message).and(satisfy { |text| text.exclude?("t0psecret") }) }
      end
    end
  end
end
