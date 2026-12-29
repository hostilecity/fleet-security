require "rails_helper"
require Rails.root.join("lib/load_test/agent_client").to_s

# How a simulated agent sends a request (LT-HERD), to a server of this spec.
RSpec.describe LoadTest::AgentClient do
  let(:dir) { Dir.mktmpdir }
  let(:turns) { [] }
  let(:turn) { ->(work, ready) { turns << ready.call; work.call } }
  let(:received) { Thread::Queue.new }
  after { FileUtils.rm_rf(dir) }

  let(:key) { OpenSSL::PKey::RSA.new(2048) }

  def certificate(name)
    OpenSSL::X509::Certificate.new.tap do |certificate|
      certificate.version, certificate.serial, certificate.public_key = 2, 1, key.public_key
      certificate.subject = certificate.issuer = OpenSSL::X509::Name.new([ [ "CN", "load test" ] ])
      certificate.not_before, certificate.not_after = 1.hour.ago, 1.hour.from_now
      certificate.add_extension(OpenSSL::X509::ExtensionFactory.new.create_extension("subjectAltName", "DNS:#{name}"))
      certificate.sign(key, "SHA256")
    end
  end

  # Answers one request with this after its body came, and closes; nil: never.
  def serve(answer, name: "vm.example.com")
    server = TCPServer.new("127.0.0.1", 0)
    stub_const("#{described_class}::PORT", server.local_address.ip_port)
    File.write("#{dir}/certificate.pem", certificate(name).to_pem)
    stub_const("LoadTest::Paths::CERTIFICATE", "#{dir}/certificate.pem")
    context = OpenSSL::SSL::SSLContext.new
    context.cert, context.key = certificate(name), key
    asked_for = nil
    context.servername_cb = ->((_, hostname)) { asked_for = hostname; nil }
    thread = Thread.new do
      tls = OpenSSL::SSL::SSLSocket.new(server.accept, context).tap { |ssl| ssl.sync_close = true }
      tls.accept
      head = tls.gets("\r\n\r\n")
      received << [ head, tls.read(head[/^Content-Length: (\d+)/, 1].to_i), asked_for ]
      answer ? tls.write(answer) : sleep
      tls.close
    rescue OpenSSL::SSL::SSLError, SystemCallError, IOError
      nil
    end
    yield described_class.new(host: "vm.example.com")
  ensure
    thread&.kill
    server&.close
  end

  it "sends it over HTTPS as the agent's hostname, and reads the answer" do
    big = "x" * 300_000
    serve("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 30\r\nETag: \"1\"\r\nX-Empty:\r\n\r\n{\"a\":1}") do |client|
      answer = client.call("POST", "/api/v1/heartbeat", { "Authorization" => "Bearer x" }, big, &turn)
      expect(answer).to have_attributes(status: 503, body: '{"a":1}', success?: false, headers: { "retry-after" => "30", "etag" => '"1"', "x-empty" => "" })
      expect(turns.size).to be >= 4 # the handshake in two, the request, the answer
      head, body, hostname = received.pop
      expect(head).to start_with("POST /api/v1/heartbeat HTTP/1.1\r\nHost: vm.example.com\r\n").and include("Connection: close\r\n", "Authorization: Bearer x\r\n", "Content-Length: 300000\r\n")
      expect([ body == big, hostname ]).to eq([ true, "vm.example.com" ])
    end
  end

  it "says for how long an answer was there already, though nobody came for it" do
    socket = client = nil
    server = TCPServer.new("127.0.0.1", 0)
    client = TCPSocket.new("127.0.0.1", server.local_address.ip_port)
    socket = server.accept
    socket.write("x")
    client.wait_readable(1)
    sleep 0.25
    expect(described_class.allocate.send(:ago, client, described_class::SINCE_DATA)).to be_between(0.2, 0.4)
  ensure
    [ socket, client, server ].compact.each(&:close)
  end

  it "takes 2xx and not modified for success" do
    { 200 => true, 204 => true, 304 => true, 302 => false, 429 => false, 500 => false }.each { |status, success| expect(described_class::Answer.new(status:, headers: {}, body: "").success?).to be(success), status.to_s }
    expect(described_class::NONE).not_to be_success
  end

  it "has no answer from a server that says nothing in time, or no HTTP, or that nobody vouches for" do
    stub_const("#{described_class}::REQUEST_SECONDS", 0.3)
    serve(nil) { |client| expect(client.call("GET", "/", {}, &turn)).to eq(described_class::NONE) }
    serve("nonsense") { |client| expect(client.call("GET", "/", {}, &turn)).to eq(described_class::NONE) }
    serve("") { |client| expect(client.call("GET", "/", {}, &turn)).to eq(described_class::NONE) }
  end

  it "has no answer from another host's certificate, or from nobody" do
    serve("HTTP/1.1 200 OK\r\n\r\n", name: "other.example.com") { |client| expect(client.call("GET", "/", {}, &turn)).to eq(described_class::NONE) }
    allow(Socket).to receive(:tcp).and_raise(Errno::ECONNREFUSED)
    expect(described_class.allocate.call("GET", "/", {}, &turn)).to eq(described_class::NONE)
  end

  it "waits until the server listens" do
    tries = 0
    allow(TCPSocket).to receive(:new).with("127.0.0.1", 3443) { (tries += 1) == 1 ? raise(Errno::ECONNREFUSED) : instance_double(TCPSocket, close: nil) }
    client = described_class.allocate
    allow(client).to receive(:sleep)
    client.wait
    expect(client).to have_received(:sleep).with(0.5).once
  end
end
