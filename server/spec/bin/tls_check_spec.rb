require "rails_helper"
require "open3"

# bin/tls-check (FR-6.15, ADR 0049): what ops/compose/fleet asks about the certificate before the server is started.
RSpec.describe "bin/tls-check" do
  let(:key) { OpenSSL::PKey::EC.generate("prime256v1") }
  let(:hosts) { { "FLEET_DASHBOARD_HOST" => "fleet.example.com", "FLEET_AGENT_HOST" => "agent.fleet.example.com" } }

  def certificate(names: hosts.values, from: 1.hour.ago, to: 1.year.from_now)
    OpenSSL::X509::Certificate.new.tap do |cert|
      cert.version = 2
      cert.serial = 1
      cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=#{names.first}")
      cert.public_key = key
      cert.not_before = from
      cert.not_after = to
      cert.add_extension(OpenSSL::X509::ExtensionFactory.new.create_extension("subjectAltName", names.map { |n| "DNS:#{n}" }.join(",")))
      cert.sign(key, OpenSSL::Digest.new("SHA256"))
    end
  end

  def check(cert, private_key: key, **settings)
    env = hosts.merge("FLEET_DASHBOARD_BEHIND_PROXY" => nil, "FLEET_TLS_CERT_BASE64" => cert && Base64.strict_encode64(cert.to_pem),
                      "FLEET_TLS_KEY_BASE64" => private_key && Base64.strict_encode64(private_key.to_pem)).merge(settings.transform_keys(&:to_s))
    Open3.capture3(env, Rails.root.join("bin/tls-check").to_s)
  end

  def refusal(...)
    out, err, status = check(...)
    expect(status.exitstatus).to eq(1)
    expect(out).to be_empty
    expect(err.lines.size).to eq(1)
    expect(err).not_to include("PRIVATE")
    err
  end

  it "accepts one certificate for both hostnames, and shows its names and its end, not the key" do
    out, err, status = check(certificate)
    expect(status).to be_success, err
    expect(out).to match(/\Acertificate: fleet\.example\.com, agent\.fleet\.example\.com, valid until \d{4}-\S+Z\n\z/)
  end

  it "says how many days are left from 60 days before the end, and which internal authority made it" do
    expect(check(certificate(to: 60.days.from_now + 1.minute)).first).not_to include("days left")
    expect(check(certificate(to: 60.days.from_now)).first).to end_with("days left: 59\n")
    made = certificate.tap do |cert|
      cert.issuer = OpenSSL::X509::Name.new([ [ "CN", "Fleet Security authority 2026-12-29 1234abcd" ] ])
      cert.sign(key, OpenSSL::Digest.new("SHA256"))
    end
    expect(check(made).first).to end_with("made by: Fleet Security authority 2026-12-29 1234abcd\n")
  end

  it "accepts a wildcard" do
    expect(check(certificate(names: %w[*.example.com *.fleet.example.com])).last).to be_success
  end

  it "refuses one that has expired, or is not valid yet" do
    expect(refusal(certificate(from: 2.days.ago, to: 1.minute.ago))).to include("it expired on")
    expect(refusal(certificate(from: 1.hour.from_now))).to include("it is not valid before")
  end

  it "refuses one without the agents' hostname" do
    expect(refusal(certificate(names: [ "fleet.example.com" ]))).to include("not FLEET_AGENT_HOST (agent.fleet.example.com)")
  end

  it "refuses one without the dashboard's hostname, unless a proxy serves the dashboard" do
    agent_only = certificate(names: [ "agent.fleet.example.com" ])
    expect(refusal(agent_only)).to include("not FLEET_DASHBOARD_HOST (fleet.example.com)")
    expect(refusal(agent_only, FLEET_DASHBOARD_BEHIND_PROXY: "false")).to include("FLEET_DASHBOARD_HOST")
    expect(check(agent_only, FLEET_DASHBOARD_BEHIND_PROXY: "true").last).to be_success
  end

  it "refuses another certificate's key, one part without the other, and none at all, which would mean no HTTPS" do
    expect(refusal(certificate, private_key: OpenSSL::PKey::EC.generate("prime256v1"))).to include("the key file is not the private key")
    expect(refusal(certificate, private_key: nil)).to include("set both the certificate file and the key file")
    expect(refusal(nil, private_key: nil)).to include("never runs without HTTPS")
  end
end
