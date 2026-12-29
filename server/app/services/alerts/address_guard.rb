module Alerts
  # Which addresses an alert may be sent to (FR-6.5, ADR 0042). A webhook is a request the server makes to an address an
  # operator typed, or that DNS answers with later, so it must not reach the server itself or a cloud's metadata service.
  # Private networks are allowed: Fleet Security is self-hosted, and so are the tools it tells.
  #
  # resolve is used when a destination is saved and again before every try, and the connection is made to the addresses it
  # returned (Webhook), so a name that answers differently a moment later (DNS rebinding) changes nothing. One refused
  # address among a name's answers refuses the name.
  module AddressGuard
    # The address is refused; the message says why, in words an operator can act on.
    class Refused < StandardError; end
    # The name has no address now.
    class Unresolved < StandardError; end

    REFUSED = {
      "0.0.0.0/8" => "unspecified", "127.0.0.0/8" => "loopback", "169.254.0.0/16" => "link-local", "192.0.0.0/24" => "reserved",
      "224.0.0.0/4" => "multicast", "240.0.0.0/4" => "reserved",
      "100.100.100.200/32" => "cloud metadata", "168.63.129.16/32" => "cloud metadata",
      "::/128" => "unspecified", "::1/128" => "loopback", "fe80::/10" => "link-local", "fec0::/10" => "site-local", "ff00::/8" => "multicast",
      "fd00:ec2::254/128" => "cloud metadata", "fd20:ce::254/128" => "cloud metadata",
      # Forms that carry an IPv4 address, which would need the IPv4 rules (and a tunnel) to judge.
      "::ffff:0:0/96" => "IPv4-mapped", "::ffff:0:0:0/96" => "IPv4-translated", "::/96" => "IPv4-compatible", "64:ff9b:1::/48" => "local NAT64", "2002::/16" => "6to4", "2001::/32" => "Teredo"
    }.map { |range, name| [ IPAddr.new(range), name ] }.freeze
    # What DNS64 answers for an IPv4-only name on an IPv6-only network: judged by the IPv4 address in its last 32 bits.
    NAT64 = IPAddr.new("64:ff9b::/96")

    module_function

    # The addresses of a host name or literal, in the resolver's order. Raises Refused or Unresolved.
    def resolve(host)
      addresses = lookup(host)
      raise Unresolved, "#{host} has no address" if addresses.empty?

      addresses.each { |address| (why = refusal(address)) && raise(Refused, "#{host} resolves to #{address} (#{why}), where alerts are never sent") }
      addresses
    end

    # Why an address is refused, or nil when it is allowed.
    def refusal(address)
      ip = IPAddr.new(address.to_s.sub(/%.*\z/, "")) # a scoped address is link-local
      range, name = REFUSED.find { |network, _| network.include?(ip) }
      return name if range

      refusal(IPAddr.new(ip.to_i & 0xffffffff, Socket::AF_INET).to_s) if NAT64.include?(ip)
    rescue IPAddr::Error
      "malformed"
    end

    def lookup(host)
      Addrinfo.getaddrinfo(host, nil, nil, :STREAM).map(&:ip_address).uniq
    rescue SocketError
      []
    end
  end
end
