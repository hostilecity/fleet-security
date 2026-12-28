require "rails_helper"
require "rake"

# bin/rails operator_api:openapi (OPS-METRICS #580): what it writes is checked in spec/contract/operator_openapi_spec.rb.
RSpec.describe "operator_api rake task" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "operator_api:openapi" } }

  it "writes the OpenAPI document" do
    Dir.mktmpdir do |dir|
      file = Pathname(dir).join("openapi.json")
      allow(OperatorApi::OpenApi).to receive(:file).and_return(file)
      expect { Rake::Task["operator_api:openapi"].execute }.to output("Wrote #{file}\n").to_stdout
      expect(file.read).to eq(OperatorApi::OpenApi.text)
    end
  end
end
