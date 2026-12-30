require "rails_helper"

# The words for what went wrong (ALERT-UI #548): each error the sender records says what to do or look at.
RSpec.describe AlertsHelper do
  {
    "HTTP 302: redirects are not followed" => "Answered 302, which sends the message on to another address. That is not followed: enter the final address",
    "no answer within 10 seconds" => "No answer within 10 seconds",
    "no answer within 10 seconds; it may still have arrived" => "No answer in time. It may still have arrived",
    "the connection failed (EOFError); it may still have arrived" => "It closed the connection without an answer. It may still have arrived",
    "not delivered within 2 days; no answer within 10 seconds; it may still have arrived" => "Not delivered within 2 days. No answer within 10 seconds. It may still have arrived",
    "TLS failed: certificate verify failed (self-signed certificate)" => "Its certificate is not trusted: self-signed certificate",
    "TLS failed: SSLError" => "No secure connection could be made",
    "the connection failed (EHOSTUNREACH)" => "This server has no route to it",
    "the connection failed (HTTPBadResponse)" => "The connection failed",
    "the destination cannot be decrypted: FLEET_ENCRYPTION_KEY changed, so make the destination again" => "Its address can no longer be read, because this server's encryption key changed. Add the destination again",
    "an error on this server (NoMethodError)" => "Something went wrong on this server",
    "not delivered within 2 days" => "Not delivered within 2 days",
    "not delivered within 2 days; HTTP 503" => "Not delivered within 2 days. Answered 503",
    "the server stopped during the last try" => "The server stopped during the last try",
    "127.0.0.1 resolves to 127.0.0.1 (loopback), where alerts are never sent" => "127.0.0.1 is this server itself. Alerts are never sent there"
  }.each do |recorded, said|
    it("says #{recorded.inspect} as #{said.inspect}") { expect(helper.alert_error_words(recorded)).to eq(said) }
  end

  it "has words for every kind of event, and for every reason to refuse an address but the IPv4-in-IPv6 forms" do
    expect([ described_class::WHEN.keys, described_class::PREVIEWS.keys ]).to all(eq(Alerts::KINDS.keys))
    expect(described_class::SEVERITY_CHOICES.keys).to eq(Alerts::SEVERITIES.keys)
    forms = [ "IPv4-mapped", "IPv4-translated", "IPv4-compatible", "local NAT64", "6to4", "Teredo" ]
    expect(Alerts::AddressGuard::REFUSED.map(&:last).uniq - forms).to match_array(described_class::REFUSED_ADDRESSES.keys)
  end
end
