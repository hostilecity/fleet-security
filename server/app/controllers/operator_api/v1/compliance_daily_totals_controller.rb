module OperatorApi
  module V1
    # GET /compliance/daily-totals?from=&to= (CIS-TREND #552, FR-6.7, ADR 0033): the fleet's compliance totals for each UTC
    # day of a range, by distribution, as ComplianceDailyTotals stored them. A day with no totals is never filled in: it is
    # left out of days and named in missing_days. Counts only: no host, no rule. A read: not audited, and it locks nothing.
    class ComplianceDailyTotalsController < BaseController
      PARAMETERS = %w[from to].freeze
      DATE = /\A\d{4}-\d{2}-\d{2}\z/
      # The most days one request reads, so an answer is a few hundred kilobytes at most.
      MAX_DAYS = 366

      requires_scope "compliance:read", :index

      def index
        from, to = range_parameters
        days = ComplianceDailyTotal.where(day: from..to).order(:day, :distribution).group_by(&:day)
        render json: { from: from.iso8601, to: to.iso8601, days: days.map { |day, rows| day_json(day, rows) },
                       missing_days: ((from..to).to_a - days.keys).map(&:iso8601) }
      end

      private

      # The rows of a day are written together, so they share taken_at.
      def day_json(day, rows)
        { day: day.iso8601, taken_at: rows.first.taken_at.utc.iso8601, distributions: rows.map { |row| distribution_json(row) } }
      end

      # With no host evaluated there are no counts, never zeros, as in the host's compliance read.
      def distribution_json(row)
        excepted = ComplianceDailyTotals::SEVERITIES.index_with { |severity| row[:"excepted_#{severity}"] }
        counts = { passed: row.passed, failed: row.failed, not_readable: row.not_readable,
                   failed_by_severity: ComplianceDailyTotals::SEVERITIES.index_with { |severity| row[severity] },
                   excepted: excepted.values.sum, excepted_by_severity: excepted }
        counts = counts.transform_values { nil } unless row.evaluated?
        { distribution: row.distribution, rules_changed: row.rules_changed, hosts_evaluated: row.hosts_evaluated, hosts_not_evaluated: row.hosts_not_evaluated, **counts }
      end

      def range_parameters
        query = request.query_parameters
        unknown = query.keys - PARAMETERS
        raise OperatorApi::InvalidRequest.new("Unknown query parameter: #{unknown.first.to_s.gsub(/[[:cntrl:]]/, '').truncate(64)}.") if unknown.any?

        from, to = PARAMETERS.map { |name| date_parameter(query, name) }
        raise AgentApi::ValidationFailed.new("from must not be after to.") if from > to
        raise AgentApi::ValidationFailed.new("The range must be at most #{MAX_DAYS} days. Ask for the rest in another request.") if to - from >= MAX_DAYS

        [ from, to ]
      end

      def date_parameter(query, name)
        value = query[name]
        raise OperatorApi::InvalidRequest.new("The #{name} query parameter is required: a UTC day such as 2026-12-01.") if value.blank?
        raise AgentApi::ValidationFailed.new("#{name} must be a UTC day such as 2026-12-01.") unless value.is_a?(String) && value.match?(DATE)

        Date.iso8601(value)
      rescue Date::Error
        raise AgentApi::ValidationFailed.new("#{name} is not a day of the calendar.")
      end
    end
  end
end
