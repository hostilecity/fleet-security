require "rails_helper"

# Puma refuses a request body over http_content_length_limit, chunked or not, before Rails sees it. The limit
# is the largest release upload, so an upload is never refused by Puma first, and nothing larger is ever
# buffered (review of #74).
RSpec.describe "config/puma.rb" do
  it "limits request bodies to the largest release upload" do
    puma = Rails.root.join("config/puma.rb").read
    expect(Integer(puma[/^http_content_length_limit (\S+)$/, 1].delete("_"))).to eq(AgentReleasesController::MAX_UPLOAD_BYTES)
  end

  # #535: Solid Queue's plugin forks its processes from Puma's main process, which has the app in single mode (0) and,
  # because Puma then preloads it, with 2 workers or more. With 1 it has not, and no background job runs.
  describe "with Solid Queue inside Puma" do
    def options(web_concurrency, in_puma: "1", processors: 4)
      allow(Concurrent).to receive(:available_processor_count).and_return(processors)
      settings = { "WEB_CONCURRENCY" => web_concurrency, "SOLID_QUEUE_IN_PUMA" => in_puma }
      stub_const("ENV", ENV.to_h.merge(settings).compact)
      Puma::Configuration.new({ config_files: [ Rails.root.join("config/puma.rb").to_s ] }, {}, ENV).tap(&:clamp).options
    end

    it "never runs one worker, which would start no job process" do
      expect([ nil, "", "  ", "0", "1", " 1 ", "2", "5" ].map { |count| options(count)[:workers] }).to eq([ 0, 0, 0, 0, 0, 0, 2, 5 ])
      expect([ 1, 2, 4 ].map { |processors| options("auto", processors:)[:workers] }).to eq([ 0, 2, 4 ])
    end

    it "has the app in the main process of a cluster" do
      expect(options("2")[:preload_app]).to be(true)
    end

    it "leaves the number to Puma when jobs have their own container" do
      expect([ nil, "1", "2" ].map { |count| options(count, in_puma: nil)[:workers] }).to eq([ 0, 1, 2 ])
    end

    it "refuses what Puma refuses" do
      expect { options("many") }.to raise_error(ArgumentError)
    end
  end
end
