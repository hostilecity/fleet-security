require "rails_helper"

RSpec.describe Alerts::AddressGuard do
  it "refuses the server itself, link-local and metadata addresses, and every form that hides one" do
    refused = %w[127.0.0.1 127.8.8.8 0.0.0.0 0.1.2.3 169.254.169.254 169.254.1.1 100.100.100.200 168.63.129.16 224.0.0.1 255.255.255.255 192.0.0.192
                 ::1 :: fe80::1 fe80::1%eth0 fec0::1 ff02::1 fd00:ec2::254 fd20:ce::254 ::ffff:127.0.0.1 ::ffff:10.0.0.5 ::ffff:7f00:1 ::127.0.0.1
                 64:ff9b::7f00:1 64:ff9b::a9fe:a9fe 64:ff9b:1::1 ::ffff:0:127.0.0.1 ::ffff:0:a9fe:a9fe 2002:7f00:1::1 2001:0:1::1 nonsense]
    expect(refused.select { |address| described_class.refusal(address).nil? }).to be_empty
  end

  it "allows private and public addresses" do
    allowed = %w[10.0.0.5 172.16.4.1 192.168.1.10 100.64.0.7 203.0.113.9 fd12:3456::1 2001:db8::1 64:ff9b::cb00:7109]
    expect(allowed.to_h { |address| [ address, described_class.refusal(address) ] }.compact).to be_empty
  end

  it "refuses a name when any of its addresses is refused, and one without an address" do
    resolve_alert_hosts_to("203.0.113.9", "127.0.0.1")
    expect { described_class.resolve("hooks.example.com") }.to raise_error(described_class::Refused, /127\.0\.0\.1 \(loopback\)/)
    resolve_alert_hosts_to
    expect { described_class.resolve("hooks.example.com") }.to raise_error(described_class::Unresolved)
    resolve_alert_hosts_to("10.0.0.5", "203.0.113.9")
    expect(described_class.resolve("hooks.example.com")).to eq(%w[10.0.0.5 203.0.113.9])
  end

  it "finds no address for a name that does not exist" do
    allow(Addrinfo).to receive(:getaddrinfo).and_raise(Socket::ResolutionError)
    expect { described_class.resolve("nowhere.example.com") }.to raise_error(described_class::Unresolved, "nowhere.example.com has no address")
  end

  it "judges a number written another way by what it is" do
    %w[2130706433 0x7f000001 127.1 localhost].each { |host| expect { described_class.resolve(host) }.to raise_error(described_class::Refused), host }
  end
end
