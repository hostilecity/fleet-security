require "rails_helper"
require "open3"

# bin/tls-authority (FR-6.15, ADR 0049 section 4), which ops/compose/fleet runs in a container of its own.
RSpec.describe "bin/tls-authority" do
  around { |example| Dir.mktmpdir { |directory| @directory = directory; example.run } }

  let(:hosts) { { "FLEET_DASHBOARD_HOST" => "fleet.example.com", "FLEET_AGENT_HOST" => "agent.fleet.example.com" } }

  def run(*arguments, input: "", **settings)
    Open3.capture3(hosts.merge(settings.transform_keys(&:to_s)), Rails.root.join("bin/tls-authority").to_s, *arguments, stdin_data: input)
  end

  def file(name) = File.read(File.join(@directory, name))
  def make = expect(run("make", @directory).last).to(be_success)
  def values(output) = output.lines(chomp: true).to_h { |line| line.split("=", 2) }

  it "makes an authority and issues with it, into files for their owner only, and prints nothing" do
    out, err, status = run("make", @directory)
    expect([ out, err, status.exitstatus ]).to eq([ "", "", 0 ])
    out, err, status = run("issue", @directory, input: file("ca.pem") + file("ca.key"))
    expect([ out, err, status.exitstatus ]).to eq([ "", "", 0 ])
    expect(Dir.children(@directory)).to match_array(%w[ca.pem ca.key tls_certificate.pem tls_key.pem])
    expect(Dir.children(@directory).map { |name| File.stat(File.join(@directory, name)).mode & 0o777 }.uniq).to eq([ 0o400 ])
  end

  it "says what there is, without a key" do
    make
    ca = file("ca.pem")
    run("issue", @directory, input: ca + file("ca.key"))
    out, = run("state", input: "== authority\n#{ca}== certificate\n#{file('tls_certificate.pem')}")
    expect(values(out)).to include("AUTHORITY_FOR_THESE_HOSTS" => "yes", "AUTHORITY_ENDING" => "no", "AUTHORITY_STARTED" => "yes", "CERTIFICATE_SIGNED_BY" => "authority",
                                   "CERTIFICATE_DAYS" => "396", "CERTIFICATE_DUE" => "no", "CERTIFICATE_STARTED" => "yes")
    expect(values(out)["AUTHORITY_FINGERPRINT"]).to eq(OpenSSL::Digest::SHA256.hexdigest(OpenSSL::X509::Certificate.new(ca).to_der).upcase.scan(/../).join(":"))

    out, = run("state", input: "== next\n#{ca}== certificate\n#{file('tls_certificate.pem')}", FLEET_AGENT_HOST: "other.example.com")
    expect(values(out)).to include("NEXT_FOR_THESE_HOSTS" => "no", "CERTIFICATE_SIGNED_BY" => "next")
  end

  it "calls a given certificate, one that cannot be read, and none somebody else's" do
    make
    [ "", "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n", Rails.root.join("../agent/trust/cloudflare-origin-ecc.pem").read ].each do |certificate|
      out, err, status = run("state", input: "== authority\n#{file('ca.pem')}== certificate\n#{certificate}")
      expect(status).to be_success, err
      expect(out).to end_with("CERTIFICATE_SIGNED_BY=other\n")
    end
  end

  it "refuses with one line that shows no key, and leaves no file" do
    make
    ca, key = file("ca.pem"), file("ca.key")
    other = OpenSSL::PKey::EC.generate("prime256v1")
    out = File.join(@directory, "out").tap { |path| Dir.mkdir(path) }
    encrypted = other.private_to_pem("aes-256-cbc", "password")
    { ca + other.private_to_pem => "does not belong", ca => "key is not there", "" => "no PEM certificate", ca + encrypted => "key is not there",
      "#{ca}-----BEGIN PRIVATE KEY-----\n#{key.lines[1]}-----END PRIVATE KEY-----\n" => "cannot be read" }.each do |input, text|
      stdout, stderr, status = run("issue", out, input:)
      expect([ stdout, stderr.lines.size, status.exitstatus ]).to eq([ "", 1, 1 ]), stderr
      expect(stderr).to include(text)
      expect(stderr).not_to include(key.lines[1].strip)
    end
    expect(Dir.children(out)).to be_empty
  end

  it "never writes over a file" do
    make
    before = file("ca.key")
    _, err, status = run("make", @directory)
    expect(status.exitstatus).to eq(1)
    expect(err).to include("could not be written")
    expect(file("ca.key")).to eq(before)
  end

  it "refuses anything but its three commands" do
    [ [], %w[make], %w[state here], %w[sign x] ].each { |arguments| expect(run(*arguments).last.exitstatus).to eq(2) }
  end
end
