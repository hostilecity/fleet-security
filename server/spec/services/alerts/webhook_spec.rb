require "rails_helper"

RSpec.describe Alerts::Webhook do
  let(:url) { "https://hooks.example.com/fleet?token=t0psecret" }
  let(:body) { %({"kind":"test"}) }

  def post(url = self.url) = described_class.post(url:, secret: "s3cret", uid: "u-1", kind: "test", body:)

  before { resolve_alert_hosts_to("203.0.113.9") }

  it "posts the body with its id, kind, time, and signature" do
    request = stub_request(:post, url).to_return(status: 204)
    freeze_time do
      expect(post).to have_attributes(code: 204, delivered?: true)
      at = Time.current.to_i.to_s
      signature = "v1=#{OpenSSL::HMAC.hexdigest('SHA256', 's3cret', "#{at}.#{body}")}"
      expect(request.with(body:, headers: { "Content-Type" => "application/json", "X-Fleet-Delivery" => "u-1", "X-Fleet-Event" => "test", "X-Fleet-Timestamp" => at,
                                            "X-Fleet-Signature" => signature })).to have_been_requested.once
    end
  end

  it "fails on anything but a 2xx, and follows no redirect" do
    target = stub_request(:any, "https://elsewhere.example.com/")
    stub_request(:post, url).to_return(status: 302, headers: { "Location" => "https://elsewhere.example.com/" })
    expect(post).to have_attributes(code: 302, error: "HTTP 302: redirects are not followed", unreachable: false)
    expect(target).not_to have_been_requested
    stub_request(:post, url).to_return(status: 400)
    expect(post).to have_attributes(code: 400, error: "HTTP 400", unreachable: false)
    stub_request(:post, url).to_return(status: 503)
    expect(post.unreachable).to be(true)
  end

  it "says what failed without the URL's path or query" do
    [ Net::ReadTimeout, Net::OpenTimeout, Errno::ECONNREFUSED, SocketError.new("t0psecret"), OpenSSL::SSL::SSLError.new("x certificate verify failed (certificate has expired)") ].each do |error|
      stub_request(:post, url).to_raise(error)
      result = post
      expect(result).to have_attributes(code: nil, unreachable: true)
      expect(result.error).not_to include("t0psecret")
    end
    expect(post.error).to eq("TLS failed: certificate verify failed (certificate has expired)")
  end

  it "makes no request to a refused address, whatever the name answered when it was saved" do
    request = stub_request(:post, url)
    resolve_alert_hosts_to("169.254.169.254")
    expect(post).to have_attributes(code: nil, error: /\(link-local\)/)
    expect(request).not_to have_been_requested
  end

  it "sends to http when that is turned on" do
    allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[allow_http: true])
    request = stub_request(:post, "http://hooks.example.lan:8080/x").to_return(status: 200)
    expect(post("http://hooks.example.lan:8080/x")).to be_delivered
    expect(request).to have_been_requested
  end

  it "takes https only unless http is turned on, and no user, password, or fragment" do
    bad = [ "http://hooks.example.com/", "ftp://hooks.example.com/", "hooks.example.com", "https://", "https://user:pw@hooks.example.com/", "https://hooks.example.com/#x", "https://hooks example",
            "https://hooks.example.com/#{'a' * 2_048}", "file:///etc/passwd" ]
    bad.each { |text| expect { described_class.parse(text) }.to raise_error(described_class::InvalidUrl), text }
    allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[allow_http: true])
    expect(described_class.parse("http://hooks.example.lan:8080/x").port).to eq(8080)
  end

  # A real TLS server on a loopback port: the guard is told to allow it, so what is under test is where the connection
  # goes and what the certificate is checked against.
  describe "over a real connection" do
    let(:key) { OpenSSL::PKey::EC.generate("prime256v1") }
    let(:certificate) do
      OpenSSL::X509::Certificate.new.tap do |cert|
        cert.version = 2
        cert.serial = 1
        cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=hooks.example.lan")
        cert.public_key = key
        cert.not_before = 1.hour.ago
        cert.not_after = 1.hour.from_now
        extensions = OpenSSL::X509::ExtensionFactory.new(cert, cert)
        cert.add_extension(extensions.create_extension("subjectAltName", "DNS:hooks.example.lan"))
        cert.add_extension(extensions.create_extension("basicConstraints", "CA:TRUE", true))
        cert.sign(key, "SHA256")
      end
    end
    let(:ca_file) { Tempfile.create("alerts-ca").tap { |file| file.write(certificate.to_pem) && file.close } }
    let(:requests) { Queue.new }
    let(:tcp) { TCPServer.new("127.0.0.1", 0) }

    around do |example|
      WebMock.disable!
      example.run
    ensure
      WebMock.enable!
    end

    before do
      resolve_alert_hosts_to("127.0.0.1")
      allow(described_class.module_parent::AddressGuard).to receive(:refusal).and_return(nil)
      allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[allow_http: false, ca_file: ca_file.path])
    end

    after do
      @server&.kill
      tcp.close
      File.unlink(ca_file.path)
    end

    def serve(answer)
      context = OpenSSL::SSL::SSLContext.new
      context.cert = certificate
      context.key = key
      server = OpenSSL::SSL::SSLServer.new(tcp, context)
      @server = Thread.new do
        loop do
          socket = server.accept
          head = +""
          head << socket.gets until head.end_with?("\r\n\r\n")
          requests << (head + socket.read(head[/content-length: (\d+)/i, 1].to_i))
          answer.respond_to?(:call) ? answer.call(socket) : socket.write(answer)
          socket.close
        rescue OpenSSL::SSL::SSLError, SystemCallError, IOError
          next
        end
      end
    end

    it "connects to the address that was checked, with the name in the request and the certificate checked against it, and no proxy" do
      serve("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
      saved = ENV.to_h.slice("https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY")
      saved.each_key { |name| ENV.delete(name) }
      ENV["https_proxy"] = "http://127.0.0.1:9"
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/in")).to have_attributes(code: 200, error: nil)
      expect(requests.pop).to start_with("POST /in HTTP/1.1").and match(/^host: hooks\.example\.lan:/i).and end_with(body)
      expect(Alerts::AddressGuard).to have_received(:lookup).once # not looked up again to connect
      expect(post("https://other.example.lan:#{tcp.addr[1]}/in").error).to start_with("TLS failed")
    ensure
      ENV.delete("https_proxy")
      saved&.each { |name, value| ENV[name] = value }
    end

    it "takes a 2xx as delivered though its body stalls or is cut short (review of #595)" do
      stub_const("Alerts::Webhook::DEADLINE", 1)
      serve(->(socket) { socket.write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n") && sleep(3) })
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/")).to have_attributes(code: 200, error: nil)
      @server.kill
      serve("HTTP/1.1 500 Oops\r\nContent-Length: 10\r\n\r\nab")
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/")).to have_attributes(code: 500, error: "HTTP 500")
    end

    it "tries a name's next address when the first does not answer, and says when none does" do
      serve("HTTP/1.1 204 No Content\r\n\r\n")
      resolve_alert_hosts_to("127.0.0.2", "127.0.0.1") # nothing listens on the first
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/")).to have_attributes(code: 204, error: nil)
      resolve_alert_hosts_to("127.0.0.2")
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/").error).to eq("the connection failed (ECONNREFUSED)")
    end

    # Second review of #662.
    it "says that it may have arrived only where the message was sent and nothing was answered" do
      serve(->(socket) { socket.close })
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/").error).to eq("the connection failed (EOFError); it may still have arrived")
      @server.kill
      stub_const("Alerts::Webhook::DEADLINE", 1)
      @server = Thread.new { tcp.accept && sleep(5) } # no TLS, so no message
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/").error).to eq("no answer within 1 seconds")
    end

    it "reads at most 64 KB of the answer, and gives up on one that never ends" do
      serve(->(socket) { socket.write("HTTP/1.1 200 OK\r\n\r\n") && loop { socket.write("x" * 16_384) } })
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/")).to have_attributes(code: 200, error: nil)
      stub_const("Alerts::Webhook::DEADLINE", 1)
      @server.kill
      serve(->(socket) { loop { socket.write("X") && sleep(0.05) } })
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      expect(post("https://hooks.example.lan:#{tcp.addr[1]}/").error).to eq("no answer within 1 seconds; it may still have arrived")
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 4
    end
  end
end
