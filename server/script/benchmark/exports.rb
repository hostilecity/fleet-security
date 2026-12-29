module FleetBenchmark
  # bin/benchmark exports (EXPORT-CSV #556, FR-6.7): makes each kind of export and downloads it, as the job and the request do, and
  # prints what a file cost: rows, time, the longest batch, sizes, and the memory the process took at most beyond what it had once
  # the app was loaded (its peak resident size, from /proc: Linux only). Fails when that passes LIMIT.
  class Exports
    LIMIT = 256.megabytes
    KINDS = { "findings" => {}, "hosts" => {}, "cis_results" => {}, "cve_hosts" => :cve, "host_findings" => :host, "audit_log" => {} }.freeze

    def initialize(only: nil) = @only = only

    def call
      abort "bin/benchmark exports reads /proc, so it needs Linux" unless File.exist?("/proc/self/clear_refs")

      operator = Operator.create_or_find_by!(google_uid: "bench-exports") { |new| new.email = "bench-exports@example.com" }
      Rails.application.eager_load!
      GC.start
      @loaded = resident("VmRSS")
      puts format("%-22s %10s %9s %11s %9s %9s %10s %12s", "export", "rows", "make s", "longest ms", "text MB", "file MB", "make +MB", "download +MB")
      over = KINDS.flat_map do |kind, filters|
        next [] if @only && !kind.include?(@only)

        ::Export::FORMATS.keys.map { |file_format| measure(operator, kind, file_format, filters_for(filters)) }
      end
      abort "over #{LIMIT / 1.megabyte} MB of extra memory" if over.compact.any? { |bytes| bytes > LIMIT }
    ensure
      ::Export.where(operator:).delete_all if operator
    end

    private

    def filters_for(filters)
      case filters
      when :host then { "host_id" => VulnerabilityFinding.order(:id).pick(:host_id) }
      when :cve then { "cve" => AdvisoryCves.of(*Advisory.where(id: VulnerabilityFinding.active.select(:advisory_id).limit(1)).pick(:advisory_id, :aliases)).first, "hosts" => "affected" }
      else filters
      end
    end

    # The most of the two peaks, or nil when the kind has nothing to export here.
    def measure(operator, kind, file_format, filters)
      return puts("#{kind}: the seed has no CVE, see --advisories-per-source") if filters.key?("cve") && filters["cve"].nil?

      export, longest = ::Export.create!(operator:, kind:, file_format:, filters:, title: kind, file_stem: kind), 0
      made, seconds = peak do
        writer = ::Exports::Writer.new(export)
        until writer.ended?
          started = FleetBenchmark.clock
          writer.write_batch
          longest = [ longest, FleetBenchmark.clock - started ].max
        end
      end
      abort "#{kind} failed: #{export.reload.failure}" unless export.reload.done?
      sent, = peak { ::Exports::Download.new(export, gzip: false).each(&:bytesize) }
      puts format("%-22s %10d %9.1f %11.0f %9.1f %9.1f %10.1f %12.1f", "#{kind} #{file_format}", export.row_count, seconds, longest * 1000, *[ export.text_size, export.byte_size, made, sent ].map { |bytes| bytes / 1.0.megabyte })
      [ made, sent ].max
    end

    # [the process's peak resident size during the block, beyond the loaded app's; its seconds]
    def peak
      GC.start
      File.write("/proc/self/clear_refs", "5") # the peak starts again from now
      started = FleetBenchmark.clock
      yield
      [ resident("VmHWM") - @loaded, FleetBenchmark.clock - started ]
    end

    def resident(name) = File.read("/proc/self/status")[/^#{name}:\s+(\d+) kB/, 1].to_i.kilobytes
  end
end
