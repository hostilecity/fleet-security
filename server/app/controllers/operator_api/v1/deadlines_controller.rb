module OperatorApi
  module V1
    # GET /deadlines (SLA-POLICY #551, ADR 0051, FR-6.8): the policy in force and the fleet's counts by it. policy null: no
    # deadlines are set. A read: not audited. Setting one takes a shell on the server (bin/rails deadlines:set).
    class DeadlinesController < BaseController
      include ListParameters

      requires_scope "findings:read", :show

      def show
        list_query # takes no parameters
        policy = DeadlinePolicy.current
        render json: { policy: policy && policy_json(policy), counts: policy && counts(policy) }
      end

      private

      def policy_json(policy)
        days = ->(own) { DeadlinePolicy::TERMS.index_with { |term| own[term] } }
        { set_at: policy.created_at.utc.iso8601, days: days.(policy.days), tags: policy.tag_days.sort.map { |tag, own| { tag:, days: days.(own) } } }
      end

      def counts(policy)
        totals = Deadlines::Totals.load(policy)
        { **totals.to_h.slice(:hosts, :hosts_unknown, :hosts_not_worked_out, :hosts_overdue, :overdue, :overdue_known_exploited, :due), unknown: totals.unknown, unknown_because: totals.because, data_stale: totals.stale }
      end
    end
  end
end
