require "rails_helper"
require Rails.root.join("lib/tls/authority").to_s

# The internal authority of a Compose installation (FR-6.15, ADR 0049 section 4).
RSpec.describe TlsAuthority do
  let(:names) { %w[fleet.example.com agent.fleet.example.com] }
  let(:now) { Time.now }
  let(:authority) { described_class.create(names, now:) }

  # What a thief of the key would sign: any certificate at all.
  def stolen_key_signs(san, authority: self.authority)
    key = OpenSSL::PKey::EC.generate("prime256v1")
    OpenSSL::X509::Certificate.new.tap do |cert|
      cert.version = 2
      cert.serial = 7
      cert.subject = OpenSSL::X509::Name.parse("/CN=stolen")
      cert.issuer = authority.certificate.subject
      cert.public_key = key
      cert.not_before = now - 60
      cert.not_after = now + 3600
      factory = OpenSSL::X509::ExtensionFactory.new(authority.certificate, cert)
      cert.add_extension(factory.create_extension("subjectAltName", san))
      cert.sign(authority.key, OpenSSL::Digest.new("SHA256"))
    end
  end

  def verdict(cert, purpose: OpenSSL::X509::PURPOSE_SSL_SERVER)
    store = OpenSSL::X509::Store.new
    store.add_cert(authority.certificate)
    store.purpose = purpose
    store.verify(cert) ? "accepted" : store.error_string
  end

  it "lasts 10 years, signs certificates and nothing under it, and says critically what it is limited to" do
    certificate = authority.certificate
    expect((certificate.not_after - now) / 1.day).to be_within(1).of(3652)
    extensions = certificate.extensions.index_by(&:oid)
    expect(extensions["basicConstraints"]).to have_attributes(value: "CA:TRUE, pathlen:0", critical?: true)
    expect(extensions["nameConstraints"]).to be_critical
    expect(authority.names).to eq(names)
    expect(authority.key.group.curve_name).to eq("prime256v1")
  end

  it "issues a certificate for both names, for 397 days, with a key of its own" do
    tls = authority.issue(names, now:)
    expect(tls.names).to eq(names)
    expect(tls.certificate.not_after - tls.certificate.not_before).to eq(397.days)
    expect(tls.certificate.not_before).to be_within(2).of(now - 1.hour)
    expect(tls.certificate.check_private_key(authority.key)).to be(false)
    expect(verdict(tls.certificate)).to eq("accepted")
    expect(authority.signed?(tls.certificate)).to be(true)
    expect(described_class.create(names).signed?(tls.certificate)).to be(false)
  end

  it "is no good to a thief for another name, any address, a mail address, or anything but a server" do
    expect(verdict(stolen_key_signs("DNS:agent.fleet.example.com"))).to eq("accepted")
    expect(verdict(stolen_key_signs("DNS:other.example.com"))).to eq("permitted subtree violation")
    expect(verdict(stolen_key_signs("DNS:fleet.example.com,DNS:other.example.com"))).to eq("permitted subtree violation")
    expect(verdict(stolen_key_signs("IP:10.99.0.10"))).to eq("excluded subtree violation")
    expect(verdict(stolen_key_signs("IP:fd00::1"))).to eq("excluded subtree violation")
    expect(verdict(stolen_key_signs("email:someone@example.com"), purpose: OpenSSL::X509::PURPOSE_SMIME_SIGN)).not_to eq("accepted")
  end

  it "refuses to sign for other hostnames than its own" do
    expect { authority.issue(%w[fleet.example.com other.example.com], now:) }.to raise_error(described_class::Error, /is for fleet.example.com and agent.fleet.example.com, not for/)
    expect { authority.issue([ "x.fleet.example.com", "agent.fleet.example.com" ], now:) }.to raise_error(described_class::Error)
  end

  it "signs with no other key, with none, and with no authority that has no limit" do
    other = described_class.create(names)
    expect { described_class.new(authority.certificate, other.key).issue(names, now:) }.to raise_error(described_class::Error, /does not belong/)
    expect { described_class.new(authority.certificate).issue(names, now:) }.to raise_error(described_class::Error, /not there/)

    key = OpenSSL::PKey::EC.generate("prime256v1")
    unlimited = OpenSSL::X509::Certificate.new.tap do |cert|
      cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=Any authority")
      cert.public_key = key
      cert.not_before = now - 60
      cert.not_after = now + 1.year
      cert.sign(key, OpenSSL::Digest.new("SHA256"))
    end
    expect { described_class.new(unlimited, key).issue(names, now:) }.to raise_error(described_class::Error, /for no hostname/)
  end

  it "refuses a clock that cannot be right, and an authority that has ended" do
    authority
    expect { authority.issue(names, now: now - 1.day) }.to raise_error(described_class::Error, /clock says .* the authority was made on/)
    expect { authority.issue(names, now: now + 11.years) }.to raise_error(described_class::Error, /ended on/)
    expect { described_class.create(names, now: Time.utc(2001)) }.to raise_error(described_class::Error, /clock says 2001-01-01/)
  end

  it "never issues one that outlasts the authority, and then says that the authority is to be replaced" do
    late = now + 9.years + 6.months
    tls = authority.issue(names, now: late)
    expect(tls.not_after).to eq(authority.certificate.not_after)
    expect(authority.due(tls.certificate, now: tls.not_after - 1.day)).to eq("too_late") # a new one would end on the same day
    expect(authority.ending?(now: late)).to be(true)
    expect(authority.ending?(now: now + 8.years)).to be(false)
  end

  it "renews from 60 days before the end" do
    certificate = authority.issue(names, now:).certificate
    expect(authority.due(certificate, now: certificate.not_after - 61.days)).to eq("no")
    expect(authority.due(certificate, now: certificate.not_after - 60.days)).to eq("yes")
  end

  it "knows an authority that was made while the clock was ahead" do
    expect([ authority.started?(now:), described_class.create(names, now: now + 3.days).started?(now:) ]).to eq([ true, false ])
  end

  it "takes full hostnames only, so nothing else gets into its limit" do
    [ "example", "", "*.example.com", "a.example.com,permitted;DNS:com", "a.example.com\n" ].each do |name|
      expect { described_class.create([ name, "agent.example.com" ]) }.to raise_error(described_class::Error, /not a full hostname/), name
    end
  end

  it "is read back from PEM, with its key or without, and says which part cannot be read" do
    pem = authority.certificate.to_pem
    expect(described_class.read(pem + authority.key.private_to_pem).issue(names, now:).names).to eq(names)
    expect(described_class.read(pem)).to have_attributes(key: nil, fingerprint: authority.fingerprint)
    damaged = ->(label) { "-----BEGIN #{label}-----\nAAAA\n-----END #{label}-----\n" }
    expect { described_class.read("") }.to raise_error(described_class::Error, /holds no PEM certificate/)
    expect { described_class.read(damaged["CERTIFICATE"]) }.to raise_error(described_class::Error, /certificate cannot be read/)
    expect { described_class.read(pem + damaged["PRIVATE KEY"]) }.to raise_error(described_class::Error, /key cannot be read/)
  end

  it "shows no key" do
    expect(authority.inspect).to match(/\A#<TlsAuthority fleet\.example\.com,agent\.fleet\.example\.com until \S+>\z/)
  end
end
