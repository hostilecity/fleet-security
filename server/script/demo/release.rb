require "openssl"

module FleetDemo
  # Agent releases to show, signed with a key made for this demo and forgotten: only its public half is written, for the server to trust.
  # The files are not agents and run nothing (their first line says so).
  class Release
    DIRECTORY = Rails.root.join("tmp/demo")
    PUBLIC_KEY = "release-keys/current.pub".freeze
    COMMENT = "fleet-agent demo release manifest".freeze

    # Trusts the key in this process. The server reads the same file through its settings (bin/demo).
    def initialize(directory: DIRECTORY)
      @key = OpenSSL::PKey.generate_key("ED25519")
      @key_id = SecureRandom.bytes(8)
      FileUtils.rm_rf(directory.join("releases"))
      directory.join(PUBLIC_KEY).tap { |path| path.dirname.mkpath }.write(public_file)
      Rails.configuration.x.releases.tap do |config|
        config.storage_dir = directory.join("releases")
        config.repository_keys_dir = directory.join("release-keys")
        config.current_key = public_file
        config.next_key = nil
      end
    end

    def import!(version, operator:)
      content = "This is demo data, not an agent. Version #{version}.\n".ljust(4096, "\0")
      manifest = { "format" => Releases::MANIFEST_FORMAT, "version" => version, "target" => Releases::TARGET, "sha256" => OpenSSL::Digest::SHA256.hexdigest(content), "size" => content.bytesize }.to_json
      Releases::Import.new(operator:, source: "upload").call(manifest:, signature: sign(manifest)) { StringIO.new(content) }.release
    end

    private

    def public_file = "untrusted comment: minisign public key of a demo\n#{Base64.strict_encode64("Ed#{@key_id}#{@key.raw_public_key}".b)}\n"

    # minisign's pre-hashed format (docs/releases.md).
    def sign(manifest)
      signature = @key.sign(nil, OpenSSL::Digest.digest("BLAKE2b512", manifest))
      "untrusted comment: signature of a demo\n#{Base64.strict_encode64("ED".b + @key_id + signature)}\n" \
        "trusted comment: #{COMMENT}\n#{Base64.strict_encode64(@key.sign(nil, signature + COMMENT.b))}\n"
    end
  end
end
