require "socket"

module LoadTest
  # Asks a running test's copy of the dashboard for one page (FR-S.8, ADR 0039, docs/backlog/specs/lt-sim-dash.md), over the
  # socket in the volume that only the test writes to. The copy is not trusted: whatever it answers, all that comes back from
  # here is a status, with the content that Markup lets through and its heading, or with a path within ROOT. nil when there
  # is no such answer in time.
  #
  # One request at a time in each web process, for SECONDS at most, and one more that waits for it for WAIT_SECONDS: so the
  # copy never holds more than those two of the real server's threads.
  class SimulatedPage
    ROOT = "/load-test/fleet".freeze
    SOCKET = "/run/load-test/copy/copy.sock".freeze
    SECONDS = 5      # from the first byte to the last
    WAIT_SECONDS = 2 # for the request before
    MAX_BYTES = 1024 * 1024 # the longest page with 1,000 hosts has 0.4 MB; from about 2,500 those that list every host have more
    MAX_HEADER_BYTES = 16 * 1024
    REDIRECTS = [ 301, 302, 303, 307, 308 ].freeze
    # Paths and header values go into the request as they are, so nothing in them may end a line.
    PLAIN = /\A[\x21-\x7e]*\z/
    PLAIN_HEADER = /\A[\x20-\x7e]*\z/
    SLOT = Thread::Queue.new([ true ])
    WAITING = Thread::Queue.new([ true ])

    Answer = Data.define(:status, :content, :heading, :redirect) do
      def initialize(status:, content: nil, heading: nil, redirect: nil) = super
    end
    TOO_LONG = Answer.new(status: 413) # trying again would not help
    Unusable = Class.new(StandardError)

    # Whether a request may be passed on: under ROOT, and with no way out of it, encoded or not.
    def self.path?(path)
      path.match?(PLAIN) && path.match?(%r{\A#{ROOT}(?:[/?]|\z)}o) && !Rack::Utils.unescape_path(path[/\A[^?]*/]).b.match?(/\.\.|\\|\0/n)
    end

    def self.get(path, host:, headers: {})
      return unless turn

      begin
        new(path, host:, headers:).call
      rescue SystemCallError, IOError, Unusable
        nil
      ensure
        SLOT.push(true)
      end
    end

    # Waits for the request before, unless another one does already.
    def self.turn
      return unless WAITING.pop(timeout: 0)

      begin
        SLOT.pop(timeout: WAIT_SECONDS)
      ensure
        WAITING.push(true)
      end
    end
    private_class_method :turn

    def initialize(path, host:, headers:)
      @path = path
      @host = host
      @headers = headers.select { |_, value| value.to_s.match?(PLAIN_HEADER) }
      @deadline = clock + SECONDS
    end

    def call
      head, body = exchange.split("\r\n\r\n", 2)
      raise Unusable if body.nil? || head.bytesize > MAX_HEADER_BYTES
      return TOO_LONG if body.bytesize > MAX_BYTES

      status = head[%r{\AHTTP/1\.[01] ([2-5]\d\d)\b}, 1].to_i
      return Answer.new(status:, redirect: within(header(head, "location"))) if REDIRECTS.include?(status)

      # A length that is not the body's is an answer cut short.
      length = header(head, "content-length")
      return Answer.new(status:) if status >= 400 # the copy's own words for it are not shown
      raise Unusable unless status == 200 && header(head, "content-type").match?(%r{\Atext/html\b}i) && (length.empty? || length.to_i == body.bytesize)

      content, heading = Markup.of(body.force_encoding(Encoding::UTF_8).scrub)
      raise Unusable unless content

      Answer.new(status:, content:, heading:)
    rescue Markup::TooMuch
      TOO_LONG
    end

    private

    # HTTP/1.0, so the answer comes in one piece and ends when the copy closes the connection. Every step is given up at the
    # deadline, connecting and sending as well.
    def exchange
      raise Unusable unless File.lstat(SOCKET).socket? # the test could put a link to another socket there

      socket = Socket.new(:UNIX, :STREAM)
      socket.connect_nonblock(Socket.pack_sockaddr_un(SOCKET)) # full: an error, which is busy as well
      request = [ "GET #{@path} HTTP/1.0", "Host: #{@host}", *@headers.map { |name, value| "#{name}: #{value}" } ].join("\r\n") << "\r\n\r\n"
      raise Unusable unless socket.write_nonblock(request) == request.bytesize

      read(socket)
    ensure
      socket&.close
    end

    def read(socket)
      answer = String.new(encoding: Encoding::BINARY)
      loop do
        left = @deadline - clock
        raise Unusable unless left.positive? && socket.wait_readable(left)

        answer << socket.read_nonblock(64 * 1024)
        return answer if answer.bytesize > MAX_BYTES + MAX_HEADER_BYTES
      rescue IO::WaitReadable
        next
      rescue EOFError
        return answer
      end
    end

    def header(head, name) = head[/^#{name}: *([^\r\n]*)/i, 1].to_s

    # A redirect's path, if it stays in the simulated fleet.
    def within(location)
      path = location.delete_prefix("https://#{@host}")
      raise Unusable unless self.class.path?(path)

      path
    end

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
