# Adding and removing tags on several hosts at once (UX-FLEET #542, FR-1.1), from the fleet list's ticked rows. Each host is changed
# through Host#edit!, as on its own page, so each has its audit entry with the tags before and after. All or none: a tag that one host
# cannot take changes nothing.
class HostTagChange
  include ActiveModel::Model

  # The list's ticked rows: a page of it, and as many as one task takes.
  MAX_HOSTS = FleetList::PER_PAGE

  attr_reader :hosts, :add, :remove

  def self.host_ids(values) = Array(values).map(&:to_s).grep(/\A[1-9]\d{0,17}\z/).map(&:to_i).uniq

  # add: a comma-separated list, as a host's own form takes it. remove: tags.
  def initialize(host_ids:, add: nil, remove: nil)
    @hosts = Host.in_fleet.where(id: host_ids).order(:name, :id).to_a
    @add = add.to_s
    @remove = Array(remove).map { |tag| Host.normalize_tag(tag) }.reject(&:empty?).uniq
  end

  def added = add.split(",").map { |tag| Host.normalize_tag(tag) }.reject(&:empty?).uniq

  # { tag => how many of the hosts have it }, by name.
  def tags = hosts.flat_map(&:tags).tally.sort.to_h

  # The number of hosts changed, or nil with the reason in errors.
  def save(actor:)
    return unless asked_for_a_change?

    Host.transaction do
      Host.in_fleet.where(id: hosts.map(&:id)).order(:id).lock.to_a.count do |host|
        tags = (host.tags - remove) | added
        next false if tags == host.tags

        change(host, tags, actor)
      end
    end
  rescue ActiveRecord::RecordInvalid => e
    errors.add(:add, "#{e.record.errors.full_messages_for(:tags).to_sentence}, on #{e.record.name}. Nothing was changed.")
    nil
  end

  private

  def change(host, tags, actor)
    host.edit!({ "tags" => tags }, actor:)
    true
  end

  def asked_for_a_change?
    invalid = added.grep_v(Host::TAG_FORMAT)
    both = added & remove
    if invalid.any? then errors.add(:add, "#{invalid.to_sentence} cannot be a tag: use 1 to 32 lowercase letters, digits, hyphens or underscores.")
    elsif both.any? then errors.add(:add, "#{both.to_sentence} cannot be both added and removed.")
    elsif added.empty? && remove.empty? then errors.add(:add, "Type a tag to add, or choose one to remove.")
    end
    errors.none?
  end
end
