require "openssl"
require "socket"
require_relative "paths"

module LoadTest
  # Sends a simulated agent's requests (FR-S.8, docs/backlog/specs/lt-herd.md): HTTPS to this container's own loopback, whatever
  # the hostname means elsewhere, a new connection each, with a real agent's time limits. Net::HTTP reads the certificate
  # again for every connection, which would make one process too slow for a thousand hosts at once.
  class AgentClient
    ADDRESS = "127.0.0.1".freeze
    PORT = 3443
    CONNECT_SECONDS = 10 # agent/src/client.rs
    REQUEST_SECONDS = 30
    READ = 16_384
    # Where struct tcp_info (linux/tcp.h) has the milliseconds since data came, and since the other side answered at all.
    SINCE_DATA = 52
    SINCE_ANSWERED = 56

    # What a request came to. status: nil when there was no answer.
    Answer = Data.define(:status, :headers, :body) do
      def success? = status&.between?(200, 299) || status == 304
    end
    NONE = Answer.new(status: nil, headers: {}, body: "")
    FAILED = [ SystemCallError, IOError, OpenSSL::SSL::SSLError ].freeze

    def initialize(host:)
      @host = host
      @context = OpenSSL::SSL::SSLContext.new
      @context.set_params(ca_file: Paths::CERTIFICATE, verify_mode: OpenSSL::SSL::VERIFY_PEER)
    end

    # Waits until the server listens.
    def wait
      TCPSocket.new(ADDRESS, PORT).close
    rescue SystemCallError
      sleep 0.5
      retry
    end

    # The block is given each piece of the work, to do it when it may, and what says for how long that could have been done
    # already. None of the pieces waits for the server.
    def call(method, path, headers, body = nil, &turn)
      deadline = clock + REQUEST_SECONDS
      socket = Socket.tcp(ADDRESS, PORT, connect_timeout: CONNECT_SECONDS)
      socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1) # as the agent's client
      tls = OpenSSL::SSL::SSLSocket.new(socket, @context).tap { |ssl| ssl.hostname = @host }
      in_time(tls, deadline, turn) { tls.connect_nonblock(exception: false).tap { |result| tls.post_connection_check(@host) unless result.is_a?(Symbol) } }
      send_all(tls, request(method, path, headers, body), deadline, turn)
      parse(read_all(tls, deadline, turn))
    rescue *FAILED
      NONE
    ensure
      socket&.close
    end

    private

    def request(method, path, headers, body)
      lines = [ "#{method} #{path} HTTP/1.1", "Host: #{@host}", "Accept: application/json", "Connection: close", *headers.map { |name, value| "#{name}: #{value}" } ]
      lines << "Content-Length: #{body.bytesize}" if body
      "#{lines.join("\r\n")}\r\n\r\n".b << body.to_s.b
    end

    def send_all(tls, data, deadline, turn)
      data = data.byteslice(in_time(tls, deadline, turn) { tls.write_nonblock(data, exception: false) }..) until data.empty?
    end

    # The server closes the connection after its answer.
    def read_all(tls, deadline, turn)
      answer = +"".b
      while (part = in_time(tls, deadline, turn) { tls.read_nonblock(READ, exception: false) })
        answer << part
      end
      answer
    end

    # What the block gives once the connection is ready for it.
    def in_time(tls, deadline, turn, &work)
      ready = -> { ago(tls.to_io, SINCE_ANSWERED) } # the connection is there
      loop do
        result = turn.call(work, ready)
        return result unless result.is_a?(Symbol)

        left = deadline - clock
        waited = left.positive? && (result == :wait_readable ? tls.to_io.wait_readable(left) : tls.to_io.wait_writable(left))
        raise IOError, "no answer in time" unless waited

        ready = -> { result == :wait_readable ? ago(tls.to_io, SINCE_DATA) : 0 }
      end
    end

    # How long ago the last data came, or the last sign that ours had: the kernel notes it, however long the thread that waits
    # for it needs to get Ruby's own lock back. In seconds.
    def ago(socket, field) = socket.getsockopt(Socket::IPPROTO_TCP, Socket::TCP_INFO).data.unpack1("L", offset: field) / 1000.0

    def parse(answer)
      head, body = answer.split("\r\n\r\n", 2)
      status, *lines = head.to_s.split("\r\n")
      status = status.to_s[%r{\AHTTP/1\.[01] (\d{3})}, 1] or return NONE
      Answer.new(status: status.to_i, headers: lines.to_h { |line| line.split(/:\s*/, 2).then { |name, value| [ name.downcase, value.to_s ] } }, body: body.to_s)
    end

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
