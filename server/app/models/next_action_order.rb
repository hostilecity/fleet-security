# The one order of "Do next" (FR-6.2), for the overview's many hosts (FleetNextActions, #541) and for one host (HostNextActions, #543):
#
# 1. What is known exploited: first the package update, then a new kernel, then a reboot, so that one reboot finishes them all, then the
#    decision on what nothing fixes. A flaw whose update is not ranked yet stands where its update would.
# 2. The reboot that finishes an update. 3. The package update or the new kernel, in the order given: the one with more fixes first.
# 4. Decisions. 5. Silent hosts. 6. Old data.
module NextActionOrder
  EXPLOITED = { update: 0, package: 0, flaw: 0, new_kernel: 1, reboot: 2, decide: 3 }.freeze
  OTHER = { reboot: 0, update: 1, package: 1, new_kernel: 1, decide: 2, silent: 3, data: 4 }.freeze

  # The block says whether an action is for something known exploited. Actions of one rank keep the order they came in.
  def self.sort(actions)
    actions.sort_by.with_index { |action, i| yield(action) ? [ 0, EXPLOITED.fetch(action.kind), i ] : [ 1, OTHER.fetch(action.kind), i ] }
  end
end
