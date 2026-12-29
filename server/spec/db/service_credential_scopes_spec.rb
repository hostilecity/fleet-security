require "rails_helper"
require Rails.root.join("db/migrate/20261228570001_add_sbom_scope_to_service_credentials")
require Rails.root.join("db/migrate/20261229005585_add_context_scope_to_service_credentials")

# The database's list of scopes is replaced whole by each migration that adds one, so a migration that does not know another's
# scope takes it away (review of #619: metrics:read of #580, sbom:read of #570).
RSpec.describe "The check on service credentials' scopes" do
  let(:migration) { AddSbomScopeToServiceCredentials.new }
  # What 20261227580001 (#580) leaves, which runs before this one.
  let(:with_metrics) { %w[hosts:preregister hosts:read compliance:read findings:read packages:read metrics:read hosts:reenroll hosts:retire] }

  def migrate(...) = ActiveRecord::Migration.suppress_messages { migration.send(...) }

  # A credential by plain SQL's rules: the check alone decides, not the model's list.
  def credential!(scope)
    ServiceCredential.issue!(name: "x", scopes: %w[hosts:read], expiry: "90d", created_by: nil).record.tap { |record| ServiceCredential.where(id: record.id).update_all(scopes: [ scope ]) }
  end

  it "keeps a metrics:read credential and takes an sbom:read one, after both migrations" do
    migrate(:replace, with_metrics)
    expect { ServiceCredential.transaction(requires_new: true) { credential!("sbom:read") } }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_scopes_valid/)
    metrics = credential!("metrics:read")
    migrate(:up)
    sbom = credential!("sbom:read")
    expect([ metrics, sbom ].map { |record| record.reload.scopes }).to eq([ %w[metrics:read], %w[sbom:read] ])
    expect { ServiceCredential.transaction(requires_new: true) { credential!("tasks:create") } }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_scopes_valid/)
  end

  it "goes back to the list with metrics:read, and refuses to while a credential has sbom:read" do
    credential!("metrics:read")
    migrate(:down)
    migrate(:up)
    credential!("sbom:read")
    expect { ServiceCredential.transaction(requires_new: true) { migrate(:down) } }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_scopes_valid/)
  end

  # #558: it adds its scope to the list in force, so a scope it does not know stays. The migrations of #553, #580 and
  # #570 write their whole list, so it has to run after them.
  describe AddContextScopeToServiceCredentials do
    let(:migration) { described_class.new }

    def list = ActiveRecord::Migration.suppress_messages { migration.send(:in_force) }

    it "keeps a scope added by a migration it does not know, up and down, and takes away only its own" do
      later = %w[hosts:read sbom:read future:read]
      migrate(:replace, later)
      future = credential!("future:read")
      migrate(:up)
      expect(list).to match_array(described_class::AFTER | later)
      expect(credential!("hosts:context").reload.scopes).to eq(%w[hosts:context])
      expect(future.reload.scopes).to eq(%w[future:read])
      expect { ServiceCredential.transaction(requires_new: true) { migrate(:down) } }.to raise_error(ActiveRecord::StatementInvalid, /service_credentials_scopes_valid/)
      ServiceCredential.where("scopes = ARRAY['hosts:context']::varchar[]").update_all(scopes: %w[hosts:read])
      migrate(:down)
      expect(list).to match_array((described_class::AFTER | later) - %w[hosts:context])
    end

    it "runs after every migration that writes a list without its scope, which would take it away" do
      others = Rails.root.glob("db/migrate/*.rb").select { |path| path.read.include?("service_credentials_scopes_valid") && path.read.exclude?("hosts:context") }
      expect(others.size).to be >= 3
      expect(others.map { |path| path.basename.to_s.to_i }.max).to be < 20261229005585
    end

    it "gives the same list when it runs again" do
      expect { migrate(:up) }.not_to change { list.sort }
    end
  end

  it "loses no scope in the order the migrations run: the last list has every earlier one's, and the model's" do
    lists = Rails.root.glob("db/migrate/*.rb").sort.map(&:read).select { |text| text.include?("service_credentials_scopes_valid") }.filter_map { |text| text[/^  AFTER = %w\[(.*?)\]/, 1]&.split }
    expect(lists.size).to be >= 2
    expect(lists.last).to include(*lists.flatten.uniq, *ServiceCredential::SCOPES)
  end
end
