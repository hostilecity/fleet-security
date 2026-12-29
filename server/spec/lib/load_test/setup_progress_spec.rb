require "rails_helper"
require Rails.root.join("lib/load_test/setup_progress").to_s

# What a set-up did so far, from the fill to the supervisor and the container's log (FR-S.8).
RSpec.describe LoadTest::SetupProgress do
  let(:dir) { Dir.mktmpdir }
  let(:progress) { { hosts: 561, of: 1_000, batches: 112, writing: 330.4, pausing: 340.6, pausing_slow: 12.2, templates: 40.7 } }

  before { { PROGRESS: "progress.json", ANSWER: "answer-ms", SAID: "said" }.each { |name, file| stub_const("LoadTest::Paths::#{name}", "#{dir}/#{file}") } }

  after { FileUtils.rm_rf(dir) }

  it "is read as it was written, or nothing" do
    expect([ described_class.read, described_class.last_step ]).to eq([ {}, nil ])
    described_class.write(progress)
    expect(described_class.read).to eq(progress)
    File.write("#{dir}/progress.json", "")
    expect(described_class.read).to eq({})
  end

  it "tells a step from none, also when it changed no figure" do
    described_class.write(progress)
    first = described_class.last_step
    expect(described_class.last_step).to eq(first)
    described_class.write(progress)
    expect(described_class.last_step).not_to eq(first)
  end

  it "is one line for the log, once, with what the time went to" do
    expect(described_class.line).to be_nil
    [ 40, 640, 33 ].each { |milliseconds| described_class.answered(milliseconds) }
    described_class.write(progress)
    expect(described_class.line).to eq("set-up: 561 of 1000 hosts made in 112 batches; 330 s writing, 341 s pausing, 12 s of that because the real server was slow; its slowest answer took 640 ms; 41 s for the template hosts")
    expect(described_class.line).to be_nil
  end

  it "is that line also when it ended among the template hosts, or on a full disk" do
    described_class.write(progress.except(:templates).merge(hosts: 0))
    allow(File).to receive(:write).and_raise(Errno::ENOSPC)
    expect(described_class.line).to start_with("set-up: 0 of 1000 hosts").and end_with("its slowest answer took 0 ms; 0 s for the template hosts")
  end
end
