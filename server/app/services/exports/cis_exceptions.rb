module Exports
  # The Exceptions page's list (CisExceptionList): the current exceptions, or the ended ones, of one check or all.
  class CisExceptions < Source
    SIZE = 500
    COLUMNS = %w[exception_id check title reference severity applies_to host_id tag hosts reason state added_at added_by until suspended_at ended_at ended_by ended_because].freeze

    def self.filters = %i[view rule]

    def initialize(filters = {})
      super
      @filters = list.filter_params.stringify_keys.transform_values(&:to_s)
    end

    def columns = COLUMNS
    def self.subject = "exception"
    def title = ended? ? "Ended exceptions" : "Current exceptions"
    def conditions = list.rule ? [ "Check: #{list.rule.current_version.title}" ] : []
    def file_stem = [ ended? ? "ended-exceptions" : "exceptions", ("filtered" if conditions.any?) ].compact.join("-")

    def batch(position)
      by_id(list.entries.includes(:host, :created_by, :ended_by, cis_rule: :current_version), position, SIZE) do |exceptions|
        hosts = CisExceptionHost.counts_by_exception(exceptions.select(&:current?).map(&:id))
        exceptions.map { |exception| row(exception, hosts[exception.id]) }
      end
    end

    private

    def list = @list ||= CisExceptionList.new(params)
    def ended? = list.view == "ended"

    def row(exception, hosts)
      version = exception.cis_rule.current_version
      state = if exception.suspended? then "suspended" elsif exception.current? then "in force" else "ended" end
      [ exception.id, exception.cis_rule.key, version.title, version.reference, version.severity, exception.target_words, exception.host_id, exception.tag, hosts, exception.reason, state,
        exception.created_at, exception.created_by&.email || "command line", exception.expires_on, exception.suspended_at, exception.ended_at, exception.ended_by&.email,
        (::CisException::ENDINGS.fetch(exception.ended_why) if exception.ended_why) ]
    end
  end
end
