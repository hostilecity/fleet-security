require "rails_helper"
require Rails.root.join("lib/load_test/supervisor").to_s

# What the load test's container runs (FR-S.8, ADR 0039). Its container, without a network, is Deploy CI's to check.
RSpec.describe LoadTest::Supervisor do
  let(:dir) { Dir.mktmpdir }
  let(:socket) { File.join(dir, "app.sock") }
  let(:output) { StringIO.new }
  let(:supervisor) { described_class.new(socket:, output:) }

  before do
    allow(Open3).to receive(:capture2).with("df", "-B1", "--output=size,avail", "/data").and_return([ "1B-blocks Avail\n     1000   400\n", nil ])
  end
  after { FileUtils.rm_rf(dir) }

  # An app that answers each check-in with the next of these, and what it was sent.
  def app_answering(*answers)
    server = UNIXServer.new(socket)
    received = []
    thread = Thread.new do
      answers.each do |answer|
        client = server.accept
        head = client.gets("\r\n\r\n")
        received << [ head, client.read(head[/content-length: (\d+)/i, 1].to_i) ]
        client.write(answer)
        client.close
      end
    end
    yield received
  ensure
    thread&.kill&.join
    server&.close
  end

  def http(status, body) = "HTTP/1.1 #{status}\r\ncontent-length: #{body.bytesize}\r\nconnection: close\r\n\r\n#{body}"

  it "deletes what a test left before it does anything else, then checks in every 5 seconds" do
    left = File.join(dir, "load-test")
    FileUtils.mkdir_p(File.join(left, "postgresql"))
    stub_const("LoadTest::Supervisor::DATA", left)
    did = []
    allow(supervisor).to receive(:check_in) { did << File.exist?(left) }
    allow(supervisor).to receive(:sleep) { |seconds| did << seconds; throw :enough if did.size == 4 }
    catch(:enough) { supervisor.run }
    expect(did).to eq([ false, 5, false, 5 ])
  end

  it "deletes one fixed folder" do
    expect(described_class::DATA).to eq("/data/load-test")
  end

  it "does nothing while that folder cannot be deleted" do
    stub_const("LoadTest::Supervisor::DATA", dir)
    allow(FileUtils).to receive(:rm_rf).with(dir)
    expect(supervisor).not_to receive(:check_in)
    expect { supervisor.run }.to raise_error(/could not be deleted/)
    allow(FileUtils).to receive(:rm_rf).and_call_original
  end

  it "sends the server's size, which the app accepts, and returns the answer" do
    allow(supervisor).to receive(:networks).and_return([])
    app_answering(http("200 OK", '{"command":"wait"}')) do |received|
      expect(supervisor.check_in).to eq("command" => "wait")
      head, body = received.first
      expect(head).to start_with("POST /load-test/check-in HTTP/1.1\r\n").and include("Host: localhost")
      expect(LoadTest::CheckInReport.parse(body)).to include("state" => "ready", "cores" => Etc.nprocessors, "disk_bytes" => 1000, "disk_free_bytes" => 400)
      expect(JSON.parse(body)["memory_bytes"]).to be > JSON.parse(body)["memory_free_bytes"]
    end
  end

  it "has no answer without the app, or with a refusal or nonsense, and logs each change once" do
    2.times { expect(supervisor.check_in).to be_nil }
    app_answering(http("503 Service Unavailable", ""), http("200 OK", "<html>"), "nonsense\r\n\r\n", "", http("200 OK", "{}"), http("200 OK", "{}")) do
      4.times { expect(supervisor.check_in).to be_nil }
      2.times { expect(supervisor.check_in).to eq({}) }
    end
    expect(output.string.lines.map { |line| line[/no answer from the app: \S+|the app answers/] })
      .to eq([ "no answer from the app: Errno::ENOENT", "no answer from the app: LoadTest::Supervisor::Refused",
               "no answer from the app: JSON::ParserError", "no answer from the app: Net::HTTPBadResponse",
               "no answer from the app: EOFError", "the app answers" ])
  end

  describe "a network, which its container must not have" do
    def interface(name, flags: Socket::IFF_UP, addr: nil) = instance_double(Socket::Ifaddr, name:, flags:, addr:)

    def networks(*interfaces)
      allow(Socket).to receive(:getifaddrs).and_return([ interface("lo", addr: Addrinfo.ip("127.0.0.1")), *interfaces ])
      supervisor.networks
    end

    it "is any interface but the loopback that is up or has an address" do
      expect(networks).to eq([])
      expect(networks(interface("eth0"), interface("eth0", addr: Addrinfo.ip("192.0.2.1")))).to eq([ "eth0" ])
      expect(networks(interface("eth1", flags: 0, addr: Addrinfo.ip("192.0.2.1")))).to eq([ "eth1" ])
      expect(networks(interface("tunl0", flags: 0))).to eq([])
    end

    it "is reported" do
      networks(interface("eth0"))
      expect(supervisor.report[:state]).to eq("network")
      networks
      expect(supervisor.report[:state]).to eq("ready")
    end
  end
end
