module LoadTest
  # Ends the load test's container when its supervisor hangs (FR-S.8): on a disk that does not answer, for example. Every
  # rule that ends a test runs in the supervisor's one loop, so a hang there would stop them all, and Stop too.
  #
  # A process of its own, which nothing of the supervisor can hold up. It reads a pipe and never touches the disk. When
  # no beat came for LIMIT seconds it kills the supervisor and what that started. With the supervisor the container ends.
  # That works only because the container runs with Docker's --init (ops/deploy/load-test.sh): as the container's first
  # process, the supervisor could not be killed from inside it, not even with KILL.
  # Each is lost without the other: when the supervisor is gone the pipe ends, and a beat nobody reads raises.
  class Watchdog
    LIMIT = 30

    def self.start(limit: LIMIT)
      Process.setpgrp # a group of their own, so that no other process can be meant
      reader, writer = IO.pipe
      fork do
        writer.close
        watch(reader, limit)
      end
      reader.close
      new(writer)
    end

    # Returns when the supervisor is gone.
    def self.watch(reader, limit)
      loop do
        return Process.kill(:KILL, -Process.getpgrp) unless reader.wait_readable(limit)

        reader.readpartial(4096)
      end
    rescue EOFError
      nil
    end

    def initialize(writer)
      @writer = writer
    end

    def beat = @writer.write_nonblock(".")
  end
end
