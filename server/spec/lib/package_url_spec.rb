require "rails_helper"

# Package URLs of dpkg packages (SBOM-EXPORT #570), against the purl project's own tests of its deb type
# (spec/fixtures/sbom/purl) and names and versions of both distributions.
RSpec.describe PackageUrl do
  published = JSON.parse(File.read(File.expand_path("../fixtures/sbom/purl/deb-test.json", __dir__))).fetch("tests")

  # The components of a package URL, read as the specification's "how to parse" says.
  def parse(url)
    rest, _, query = url.partition("?")
    path, _, version = rest.rpartition("@")
    _, namespace, name = path.delete_prefix("pkg:").split("/")
    decode = ->(text) { URI::RFC2396_PARSER.unescape(text) }
    [ decode.(namespace), decode.(name), decode.(version), query.split("&").to_h { |pair| pair.split("=", 2).then { |key, value| [ key, decode.(value) ] } } ]
  end

  it "builds every URL the purl project's deb tests build" do
    builds = published.select { |test| test["test_type"] == "build" }
    expect(builds.size).to be >= 5
    builds.each do |test|
      input = test["input"]
      expect(described_class.deb(namespace: input["namespace"], name: input["name"], version: input["version"], **input["qualifiers"].symbolize_keys)).to eq(test["expected_output"])
    end
  end

  {
    # Debian: "+" in names, epochs, binary rebuilds, backports.
    [ "debian", "libstdc++6", "14.2.0-19", "amd64", "gcc-14" ] => "pkg:deb/debian/libstdc%2B%2B6@14.2.0-19?arch=amd64&distro=debian-13&upstream=gcc-14",
    [ "debian", "g++", "4:14.2.0-1", "amd64", "gcc-defaults" ] => "pkg:deb/debian/g%2B%2B@4:14.2.0-1?arch=amd64&distro=debian-13&upstream=gcc-defaults",
    [ "debian", "zlib1g", "1:1.3.dfsg+really1.3.1-1+b1", "i386", "zlib" ] => "pkg:deb/debian/zlib1g@1:1.3.dfsg%2Breally1.3.1-1%2Bb1?arch=i386&distro=debian-13&upstream=zlib",
    [ "debian", "tzdata", "2025b-4+deb13u1", "all", "tzdata" ] => "pkg:deb/debian/tzdata@2025b-4%2Bdeb13u1?arch=all&distro=debian-13&upstream=tzdata",
    [ "debian", "linux-image-amd64", "6.16.3-1~bpo13+1", "amd64", "linux-signed-amd64" ] => "pkg:deb/debian/linux-image-amd64@6.16.3-1~bpo13%2B1?arch=amd64&distro=debian-13&upstream=linux-signed-amd64",
    # Ubuntu: the same, and its own version suffixes.
    [ "ubuntu", "libssl3t64", "3.5.5-1ubuntu3.1", "amd64", "openssl" ] => "pkg:deb/ubuntu/libssl3t64@3.5.5-1ubuntu3.1?arch=amd64&distro=ubuntu-26.04&upstream=openssl",
    [ "ubuntu", "libsigc++-2.0-0v5", "2.12.1-3build1", "amd64", "libsigc++-2.0" ] => "pkg:deb/ubuntu/libsigc%2B%2B-2.0-0v5@2.12.1-3build1?arch=amd64&distro=ubuntu-26.04&upstream=libsigc%2B%2B-2.0",
    [ "ubuntu", "vim-common", "2:9.1.2141-1ubuntu4", "all", "vim" ] => "pkg:deb/ubuntu/vim-common@2:9.1.2141-1ubuntu4?arch=all&distro=ubuntu-26.04&upstream=vim",
    [ "ubuntu", "php8.5-cli", "8.5.8-1ubuntu0.1~esm1", "amd64", "php8.5" ] => "pkg:deb/ubuntu/php8.5-cli@8.5.8-1ubuntu0.1~esm1?arch=amd64&distro=ubuntu-26.04&upstream=php8.5"
  }.each do |(distribution, name, version, arch, upstream), url|
    it "gives #{name} #{version} of #{distribution} one URL, which reads back as the same package" do
      distro = { "debian" => "debian-13", "ubuntu" => "ubuntu-26.04" }.fetch(distribution)
      expect(described_class.deb(namespace: distribution, name:, version:, arch:, distro:, upstream:)).to eq(url)
      expect(parse(url)).to eq([ distribution, name, version, { "arch" => arch, "distro" => distro, "upstream" => upstream } ])
    end
  end

  it "encodes every separator an agent can put in a version, so it cannot add a qualifier or end the URL" do
    version = "1@2?arch=evil&x=y#z/%41;*"
    url = described_class.deb(namespace: "Debian", name: "x", version:, arch: "amd64", repository_url: "https://example.com/a b")
    expect(url).to eq("pkg:deb/debian/x@1%402%3Farch%3Devil%26x%3Dy%23z%2F%2541%3B%2A?arch=amd64&repository_url=https:%2F%2Fexample.com%2Fa%20b")
    expect(parse(url).values_at(1, 2)).to eq([ "x", version ])
  end

  it "leaves out a qualifier or a version that has no value" do
    expect(described_class.deb(namespace: "ubuntu", name: "bash", version: nil, arch: "amd64", upstream: nil, distro: "")).to eq("pkg:deb/ubuntu/bash?arch=amd64")
  end
end
