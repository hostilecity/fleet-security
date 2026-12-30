require "openssl"
require "securerandom"
require_relative "server_tls"

# The internal certificate authority of a server installed with Docker Compose (FR-6.15, ADR 0049 section 4), for those who
# bring no certificate: makes the authority, and signs the server's certificate with it. bin/tls-authority runs it, in a
# container of its own. Plain Ruby: no Rails, no database. The running server never loads it.
#
# The authority can sign for the server's two hostnames only: a critical name constraint in its own certificate says so,
# and every program that checks certificates holds it to that. The constraint also rules out every IP address, because a
# list of DNS names alone does not limit those. By the standard's rule (RFC 5280, 4.2.1.10) a permitted name includes the names
# below it. The agent (rustls) holds a trusted authority to its limit, but not to its end or its path length. It is for servers only (extended key usage), so it is no good for signing mail or programs either.
class TlsAuthority
  class Error < StandardError; end

  DAY = 86_400
  AUTHORITY_DAYS = 3_652 # 10 years
  CERTIFICATE_DAYS = 397
  RENEW_DAYS = 60 # renewed from this many days before the end
  EARLIER = 3_600 # certificates start an hour ago, for agents whose clock is a little behind
  # A right clock cannot be earlier than this file, which came with the server's image.
  OLDEST_NOW = File.mtime(__FILE__)
  HOSTNAME = /\A(?=.{1,253}\z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])\z/
  EVERY_ADDRESS = "excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0".freeze
  CURVE = "prime256v1".freeze
  PEM_KEY = /-----BEGIN (?:EC )?PRIVATE KEY-----.+?-----END (?:EC )?PRIVATE KEY-----/m

  attr_reader :certificate, :key

  # A new authority for these two hostnames.
  def self.create(names, now: Time.now)
    names.each { |name| raise Error, "#{name.inspect} is not a full hostname" unless name.match?(HOSTNAME) }
    refuse_early_clock(now, OLDEST_NOW, "this version of the server was made")

    key = OpenSSL::PKey::EC.generate(CURVE)
    # A name of its own for each authority, so that an old and a new one are told apart.
    subject = OpenSSL::X509::Name.new([ [ "CN", "Fleet Security authority #{now.utc.strftime('%Y-%m-%d')} #{SecureRandom.hex(4)}" ] ])
    certificate = build(subject, subject, key, now - EARLIER, now + AUTHORITY_DAYS * DAY)
    extend_with(certificate, certificate,
                [ "basicConstraints", "CA:TRUE,pathlen:0", true ],
                [ "keyUsage", "keyCertSign", true ],
                [ "extendedKeyUsage", "serverAuth", false ],
                [ "nameConstraints", [ *names.map { |name| "permitted;DNS:#{name}" }, EVERY_ADDRESS ].join(","), true ],
                [ "subjectKeyIdentifier", "hash", false ])
    new(certificate.sign(key, OpenSSL::Digest.new("SHA256")), key)
  end

  # From PEM: its certificate, and its key when that is there too.
  def self.read(pem)
    certificate = pem[ServerTls::PEM_CERTIFICATE] or raise Error, "the authority's file holds no PEM certificate"
    private_key = pem[PEM_KEY]
    # The empty password: an encrypted key is refused instead of asked about.
    new(OpenSSL::X509::Certificate.new(certificate), private_key && OpenSSL::PKey.read(private_key, ""))
  rescue OpenSSL::X509::CertificateError
    raise Error, "the authority's certificate cannot be read"
  rescue OpenSSL::PKey::PKeyError
    raise Error, "the authority's key cannot be read"
  end

  def self.refuse_early_clock(now, earliest, event)
    return if now >= earliest
    raise Error, "this machine's clock says #{now.utc.iso8601}, but #{event} on #{earliest.utc.iso8601}. Set the clock first"
  end

  def self.build(subject, issuer, public_key, from, to)
    OpenSSL::X509::Certificate.new.tap do |certificate|
      certificate.version = 2
      certificate.serial = SecureRandom.random_number(1 << 158) + 1
      certificate.subject = subject
      certificate.issuer = issuer
      certificate.public_key = public_key
      certificate.not_before = from
      certificate.not_after = to
    end
  end
  private_class_method :build

  def self.extend_with(certificate, issuer, *extensions)
    factory = OpenSSL::X509::ExtensionFactory.new(issuer, certificate)
    extensions.each { |name, value, critical| certificate.add_extension(factory.create_extension(name, value, critical)) }
  end
  private_class_method :extend_with

  def initialize(certificate, key = nil)
    @certificate = certificate
    @key = key
  end

  # The hostnames that its own certificate limits it to; none for a certificate without such a limit.
  def names
    constraint = certificate.extensions.find { |extension| extension.oid == "nameConstraints" && extension.critical? } or return []
    permitted = OpenSSL::ASN1.decode(constraint.value_der).value.find { |part| part.tag.zero? } or return []
    permitted.value.map { |subtree| subtree.value.first }.select { |name| name.tag == 2 }.map(&:value)
  end

  def for?(hostnames) = names.sort == hostnames.sort

  def signed?(other) = other.issuer == certificate.subject && other.verify(certificate.public_key)

  # As `openssl x509 -fingerprint -sha256` shows it.
  def fingerprint = OpenSSL::Digest::SHA256.hexdigest(certificate.to_der).upcase.scan(/../).join(":")

  # A certificate for these hostnames with a new key, as a ServerTls. It has passed the checks an agent makes.
  def issue(hostnames, now: Time.now)
    raise Error, "the authority's key is not there" unless key
    raise Error, "this key does not belong to the authority's certificate" unless key.private? && certificate.check_private_key(key)
    raise Error, "the authority is for #{names.empty? ? 'no hostname' : names.join(' and ')}, not for #{hostnames.join(' and ')}" unless self.for?(hostnames)
    self.class.refuse_early_clock(now, certificate.not_before, "the authority was made")
    self.class.refuse_early_clock(now, OLDEST_NOW, "this version of the server was made")
    raise Error, "the authority ended on #{certificate.not_after.utc.iso8601}" if certificate.not_after <= now

    server_key = OpenSSL::PKey::EC.generate(CURVE)
    from = now - EARLIER
    issued = sign(server_key, hostnames, from, [ from + CERTIFICATE_DAYS * DAY, certificate.not_after ].min)
    verified(issued, hostnames, now)
    ServerTls.new(issued.to_pem, server_key.private_to_pem)
  end

  # Whether a certificate of this authority is near its end: "yes" when it is to be renewed, and "too_late" when the
  # authority itself ends then, so that a new one would last no longer.
  def due(other, now: Time.now)
    return "no" if other.not_after - now > RENEW_DAYS * DAY
    other.not_after < certificate.not_after ? "yes" : "too_late"
  end

  # Not when it was made while the clock was ahead. No certificate of it is good for anything until then.
  def started?(now: Time.now) = certificate.not_before <= now

  # Whether it is time to replace the authority: a new certificate would no longer last its full time and be renewed in it.
  def ending?(now: Time.now) = certificate.not_after - now < (CERTIFICATE_DAYS + RENEW_DAYS) * DAY

  # Never shows the key.
  def inspect = "#<TlsAuthority #{names.join(',')} until #{certificate.not_after.utc.iso8601}>"

  private

  def sign(server_key, hostnames, from, to)
    self.class.send(:build, OpenSSL::X509::Name.new([ [ "CN", "Fleet Security server" ] ]), certificate.subject, server_key, from, to).tap do |issued|
      self.class.send(:extend_with, issued, certificate,
                      [ "basicConstraints", "CA:FALSE", true ],
                      [ "keyUsage", "digitalSignature", true ],
                      [ "extendedKeyUsage", "serverAuth", false ],
                      [ "subjectAltName", hostnames.map { |name| "DNS:#{name}" }.join(","), false ],
                      [ "subjectKeyIdentifier", "hash", false ],
                      [ "authorityKeyIdentifier", "keyid:always", false ])
      issued.sign(key, OpenSSL::Digest.new("SHA256"))
    end
  end

  def verified(issued, hostnames, now)
    store = OpenSSL::X509::Store.new
    store.add_cert(certificate)
    store.purpose = OpenSSL::X509::PURPOSE_SSL_SERVER
    store.time = now
    raise Error, "the new certificate does not pass its own check: #{store.error_string}" unless store.verify(issued)
    missing = hostnames.reject { |name| OpenSSL::SSL.verify_certificate_identity(issued, name) }
    raise Error, "the new certificate does not cover #{missing.join(' and ')}" if missing.any?
  end
end
