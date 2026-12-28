# Package URLs of dpkg packages (SBOM-EXPORT #570, FR-6.7), as the purl specification builds them (ECMA-427, clause 5) and
# its "deb" type defines them:
#
#   pkg:deb/debian/libstdc%2B%2B6@14.2.0-19?arch=amd64&distro=debian-13&upstream=gcc-14
#
# - The namespace is the distribution's os-release ID, in lower case. The version is dpkg's whole version: a deb's epoch is
#   part of it ("1:2.4.47-2"), not a qualifier as an rpm's is.
# - Letters, digits, ".", "-", "_", "~" and ":" are never percent-encoded, and everything else is. The specification gives
#   one spelling, so equal packages have equal URLs.
# - Qualifiers are in the order of their keys, and one without a value is left out. The specification defines arch and
#   repository_url, and uses distro in its deb examples. upstream, the source package, is not in it: it is the name that
#   scanners such as Syft and Grype use. The source's version is not reported, so it is never given.
module PackageUrl
  UNENCODED = /[^A-Za-z0-9.\-_~:]/n

  module_function

  def deb(namespace:, name:, version: nil, **qualifiers)
    url = "pkg:deb/#{encode(namespace.downcase)}/#{encode(name.downcase)}"
    url << "@" << encode(version) if version.present?
    pairs = qualifiers.compact_blank.sort.map { |key, value| "#{key}=#{encode(value)}" }
    pairs.empty? ? url : "#{url}?#{pairs.join('&')}"
  end

  def encode(text) = text.b.gsub(UNENCODED) { |byte| format("%%%02X", byte.ord) }.force_encoding(Encoding::UTF_8)
end
