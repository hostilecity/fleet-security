# The one order of "Do next" (FR-6.2), for the overview's many hosts (FleetNextActions, #541) and for one host (HostNextActions, #543):
#
# 1. What is known exploited: first the package update, then a new kernel, then a reboot, so that one reboot finishes them all, then the
#    decision on what nothing fixes. A flaw whose update is not ranked yet stands where its update would.
# 2. Overdue findings (SLA-POLICY #551; owner, 2026-12-29). 3. The reboot that finishes an update. 4. The package update or the new kernel, in the order given: the one with more fixes first.
# 5. Decisions. 6. Silent hosts. 7. Old data.
module NextActionOrder
  EXPLOITED = { update: 0, package: 0, flaw: 0, new_kernel: 1, reboot: 2, decide: 3 }.freeze
  OTHER = { overdue: 0, reboot: 1, update: 2, package: 2, new_kernel: 2, decide: 3, silent: 4, data: 5 }.freeze

  # The block says whether an action is for something known exploited. Actions of one rank keep the order they came in.
  def self.sort(actions)
    actions.sort_by.with_index { |action, i| yield(action) ? [ 0, EXPLOITED.fetch(action.kind), i ] : [ 1, OTHER.fetch(action.kind), i ] }
  end
end
