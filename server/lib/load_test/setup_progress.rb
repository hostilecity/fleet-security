require "json"
require_relative "paths"

module LoadTest
  # How far a test's set-up is, and what it spent its time on (FR-S.8, docs/backlog/specs/lt-fill.md#how-it-fills): written by the
  # fill after every step, read by the supervisor. Plain Ruby.
  module SetupProgress
    module_function

    def write(progress)
      File.write("#{Paths::PROGRESS}.new", JSON.generate(progress))
      File.rename("#{Paths::PROGRESS}.new", Paths::PROGRESS)
    end

    # What was written last, or nothing.
    def read
      JSON.parse(File.read(Paths::PROGRESS), symbolize_names: true)
    rescue SystemCallError, JSON::ParserError
      {}
    end

    # Another value after every step, or nil before the first.
    def last_step
      File.stat(Paths::PROGRESS).then { |file| [ file.ino, file.mtime ] }
    rescue SystemCallError
      nil
    end

    # One line on the whole of it for the container's log, once: when it is done, when the test ends before that, or at the
    # next start if neither could say it.
    def line
      return if File.exist?(Paths::SAID) || (progress = read).empty?

      say_once
      format("set-up: %<hosts>d of %<of>d hosts made in %<batches>d batches; %<writing>.0f s writing, %<pausing>.0f s pausing, %<pausing_slow>.0f s of that because the real server was slow; " \
             "its slowest answer took %<slowest>d ms; %<templates>.0f s for the template hosts", templates: 0, **progress, slowest: slowest_answer)
    end

    def say_once
      File.write(Paths::SAID, "")
    rescue SystemCallError # a full disk; the line may come twice then
      nil
    end

    # The real server's last answer, and its slowest in this test, in milliseconds.
    def answered(milliseconds) = File.write(Paths::ANSWER, "#{milliseconds} #{[ milliseconds, slowest_answer ].max}")

    def slowest_answer
      File.read(Paths::ANSWER).split.last.to_i
    rescue SystemCallError
      0
    end
  end
end
