module OperatorApi
  module V1
    # GET /cis-exceptions (CIS-EXCEPTIONS #550, ADR 0044, FR-6.6): the exceptions to CIS-aligned rules that have not ended, in
    # force and suspended, by id, PAGE_SIZE at a time. A read: not audited. Rule keys, never rule text, as the compliance
    # read; the reason is the operator's own words. Not who made one: that is in the audit log.
    class CisExceptionsController < BaseController
      PAGE_SIZE = 50
      CURSOR = /\A\d{1,18}\z/

      requires_scope "compliance:read", :index

      def index
        after = after_parameter
        scope = CisException.listed.includes(:cis_rule, :host).order(:id).limit(PAGE_SIZE + 1)
        exceptions = (after ? scope.where(CisException.arel_table[:id].gt(after)) : scope).to_a
        page = exceptions.first(PAGE_SIZE)
        hosts = CisExceptionHost.counts_by_exception(page.map(&:id))
        render json: { exceptions: page.map { |exception| exception_json(exception, hosts[exception.id]) }, next_after: exceptions.size > PAGE_SIZE ? page.last.id : nil }
      end

      private

      def exception_json(exception, hosts)
        {
          id: exception.id, rule: exception.cis_rule.key, host: (exception.host && { id: exception.host.id, hostname: exception.host.hostname }), tag: exception.tag,
          reason: exception.reason, severity: exception.severity, created_at: exception.created_at.utc.iso8601, expires_on: exception.expires_on.iso8601,
          state: exception.suspended? ? "suspended" : "in_force", suspended_at: exception.suspended_at&.utc&.iso8601,
          suspended_severity: exception.suspended_severity, excepted_hosts: hosts
        }
      end

      def after_parameter
        query = request.query_parameters
        unknown = query.keys - [ "after" ]
        raise OperatorApi::InvalidRequest.new("Unknown query parameter: #{unknown.first.to_s.gsub(/[[:cntrl:]]/, '').truncate(64)}.") if unknown.any?

        after = query["after"]
        raise AgentApi::ValidationFailed.new("after must be an exception id from next_after.") unless after.nil? || (after.is_a?(String) && after.match?(CURSOR))

        after&.to_i
      end
    end
  end
end
