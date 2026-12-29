require "rails_helper"

# Asking a running test's copy for a page (FR-S.8, docs/backlog/specs/lt-sim-dash.md). The copy here is not to be trusted.
RSpec.describe LoadTest::SimulatedPage do
  let(:dir) { Dir.mktmpdir }
  let(:socket) { "#{dir}/copy.sock" }

  before { stub_const("#{described_class}::SOCKET", socket) }

  after do
    @thread&.kill&.join
    @server&.close
    FileUtils.rm_rf(dir)
  end

  # Listens as the copy does; the block answers. Requests are kept in @asked.
  def copy(at: socket, &answer)
    @asked = []
    @server = UNIXServer.new(at)
    @thread = Thread.new do
      loop do
        client = @server.accept
        @asked << client.gets("\r\n\r\n")
        answer.call(client)
      rescue SystemCallError
        nil
      ensure
        client&.close
      end
    end
  end

  def html(body, status: "200 OK", more: "") = "HTTP/1.0 #{status}\r\nContent-Type: text/html; charset=utf-8\r\n#{more}\r\n#{body}"
  def get(path = "/load-test/fleet/", **headers) = described_class.get(path, host: "fleet.example.com", headers:)

  it "sends a GET with the path as it came and the headers given, and brings back the status and what may be shown of the page" do
    copy { |client| client.write html("<main><p>caf\u00e9</p></main>", more: "Content-Length: 25\r\nSet-Cookie: a=1\r\n") }
    answer = get("/load-test/fleet/hosts/1?q=a%2Fb", Accept: "text/html", "User-Agent": "Example")
    expect(answer).to have_attributes(status: 200, content: "<p>caf\u00e9</p>", heading: "", redirect: nil)
    expect(@asked).to eq([ "GET /load-test/fleet/hosts/1?q=a%2Fb HTTP/1.0\r\nHost: fleet.example.com\r\nAccept: text/html\r\nUser-Agent: Example\r\n\r\n" ])
  end

  it "leaves out a header that would end its line, and mends text that is no UTF-8" do
    copy { |client| client.write html("<main>a\xFFb</main>".b) }
    expect(get(Accept: "a\r\nCookie: b", "User-Agent": nil).content).to eq("a\u{FFFD}b")
    expect(@asked.sole).to eq("GET /load-test/fleet/ HTTP/1.0\r\nHost: fleet.example.com\r\nUser-Agent: \r\n\r\n")
  end

  it "takes a page of 1 MB, and none that is larger" do
    size = 1024 * 1024
    copy { |client| client.write html("<main>".ljust(size, "x")) }
    expect(get.content.size).to eq(size - 6)
    size += 1
    expect(get).to have_attributes(status: 413, content: nil)
  end

  it "stops reading at the limit, long before the deadline" do
    sent = 0
    copy { |client| client.write html("<main>"); loop { sent += client.write("x" * 65_536) } }
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    expect(get.status).to eq(413)
    expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1
    expect(sent).to be < 3 * 1024 * 1024
  end

  it "says that a page of too many elements is too long to show" do
    copy { |client| client.write html("<main>#{'<br>' * 31_000}</main>") }
    expect(get).to have_attributes(status: 413, content: nil, redirect: nil)
  end

  it "says only the status of an error, whatever comes with it" do
    copy { |client| client.write "HTTP/1.0 406 Not Acceptable\r\n\r\n<main>gone</main>" }
    expect(get).to have_attributes(status: 406, content: nil, redirect: nil)
  end

  it "takes nothing but a whole page of HTML" do
    answers = {
      "a script" => "HTTP/1.0 200 OK\r\nContent-Type: text/javascript\r\n\r\nalert(1)", "no type" => "HTTP/1.0 200 OK\r\n\r\n<p>", "no body" => "HTTP/1.0 204 No Content\r\nContent-Type: text/html\r\n\r\n",
      "no HTTP" => "hello\r\n\r\nhello", "no main part" => html("<p>x</p>"), "no end of the header" => "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n", "a page cut short" => html("<p>", more: "Content-Length: 400\r\n"),
      "a long header" => html("<p>", more: "X: #{'x' * 17_000}\r\n"), "endless bytes" => :endless, "an interim answer" => "HTTP/1.0 101 Switching Protocols\r\nContent-Type: text/html\r\n\r\n"
    }
    answer = nil
    copy { |client| answer == :endless ? loop { client.write "x" * 65_536 } : client.write(answer) }
    answers.each { |what, text| answer = text; expect(get).to be_nil, what }
    expect(@asked.size).to eq(answers.size)
  end

  it "passes on a redirect only within the simulated fleet" do
    location = nil
    copy { |client| client.write "HTTP/1.0 302 Found\r\nLocation: #{location}\r\n\r\n" }
    { "https://fleet.example.com/load-test/fleet/risk?a=1" => "/load-test/fleet/risk?a=1", "/load-test/fleet" => "/load-test/fleet" }.each do |given, path|
      location = given
      expect(get).to have_attributes(status: 302, content: nil, redirect: path)
    end
    [ "https://attacker.example/load-test/fleet/", "//attacker.example/", "/settings", "/load-test/fleets", "/load-test/fleet/../../settings", "/load-test/fleet/%2e%2E/settings", "https://fleet.example.com.attacker.example/load-test/fleet",
      "https://fleet.example.com@attacker.example/", "/load-test/fleet\\..\\settings", "javascript:alert(1)", "" ].each do |given|
      location = given
      expect(get).to be_nil, given
    end
  end

  it "knows which paths may be asked for" do
    good = %w[/load-test/fleet /load-test/fleet/ /load-test/fleet?q=1 /load-test/fleet/hosts/1/packages?q=.. /load-test/fleet/a.b]
    bad = [ "/load-test/fleet/..", "/load-test/fleet/%2e%2e/x", "/load-test/fleet/%2E./x", "/load-test/fleet/..%2fsettings", "/load-test/fleet/a%5cb", "/load-test/fleet/%00", "/load-test/fleet/a b", "/load-test/fleet/a\r\nb",
            "/load-test/fleetx", "/load-test", "//load-test/fleet", "/load-test/fleet/\u00e9" ]
    expect(good.reject { |path| described_class.path?(path) } + bad.select { |path| described_class.path?(path) }).to eq([])
  end

  describe "the socket" do
    it "must be one: no link, even to a real socket, no file, and not missing" do
      copy(at: "#{dir}/other.sock") { |client| client.write html("<main><p>") }
      expect(get).to be_nil
      File.symlink("#{dir}/other.sock", socket)
      expect(get).to be_nil
      File.unlink(socket)
      File.write(socket, "")
      expect(get).to be_nil
      expect(@asked).to eq([])
    end

    it "is given up at once when nobody listens on it, or too many wait" do
      UNIXServer.new(socket).close
      expect(get).to be_nil
      File.unlink(socket)
      @server = UNIXServer.new(socket)
      @server.listen(0)
      waiting = [ UNIXSocket.new(socket) ]
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      expect(get).to be_nil
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1
      waiting.each(&:close)
    end

    it "must take the whole request at once" do
      copy { |client| client.write html("<main><p>") }
      allow_any_instance_of(Socket).to receive(:write_nonblock).and_return(10)
      expect(get).to be_nil
    end
  end

  it "has a deadline for the whole answer, however it trickles" do
    stub_const("#{described_class}::SECONDS", 0.4)
    copy { |client| client.write html(""); loop { client.write "x"; sleep 0.05 } }
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    expect(get.status).to eq(413)
    expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be_between(0.35, 1.5)
  end

  it "reads on when the socket had nothing after all" do
    copy { |client| client.write html("<main><p>") }
    calls = 0
    allow_any_instance_of(Socket).to receive(:read_nonblock).and_wrap_original { |read, *rest| (calls += 1) == 1 ? raise(IO::EAGAINWaitReadable) : read.call(*rest) }
    expect(get.content).to eq("<p></p>")
  end

  it "asks one page at a time in each web process, and waits no longer than it may for the one before" do
    stub_const("#{described_class}::WAIT_SECONDS", 0.1)
    release = Thread::Queue.new
    copy { |client| release.pop; client.write html("<main><p>") }
    first = Thread.new { get }
    sleep 0.01 until @asked.any?
    expect(get).to be_nil
    expect(@asked.size).to eq(1)
    2.times { release << true }
    expect(first.value.content).to eq("<p></p>")
    expect(get.content).to eq("<p></p>")
  end

  it "lets one request wait, so that others hold no thread of the real server" do
    release = Thread::Queue.new
    copy { |client| release.pop; client.write html("<main><p>") }
    first = Thread.new { get }
    sleep 0.01 until @asked.any?
    second = Thread.new { get }
    sleep 0.01 until described_class::SLOT.num_waiting == 1 && described_class::WAITING.empty?
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    expect(get.status).to eq(413)
    expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 0.5
    2.times { release << true }
    expect([ first.value.content, second.value.content ]).to eq([ "<p></p>", "<p></p>" ])
  end

  it "listens where the container puts it" do
    socket = %("/run/load-test/copy/copy.sock".freeze)
    expect(%w[lib/load_test/paths.rb app/services/load_test/simulated_page.rb].map { |file| Rails.root.join(file).read }).to all(include(socket))
  end
end
