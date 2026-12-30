require "rails_helper"
require "open3"

# bin/docker-entrypoint (#198): migrates before the server by default, skips it with FLEET_DB_PREPARE=false, and
# refuses a transaction pooler unless migrations are off, since no node migrates through the pooler. Also reads secrets
# from files (FR-6.15, ADR 0049).
RSpec.describe "bin/docker-entrypoint" do
  around do |example|
    Dir.mktmpdir do |dir|
      @dir = dir
      FileUtils.cp(Rails.root.join("bin/docker-entrypoint"), File.join(dir, "entrypoint"))
      FileUtils.mkdir(File.join(dir, "bin"))
      FileUtils.cp(Rails.root.join("bin/tls-matching-key"), File.join(dir, "bin"))
      File.write(File.join(dir, "bin/rails"), "#!/bin/sh\necho \"rails $*\"\n")
      File.chmod(0o755, File.join(dir, "bin/rails"))
      example.run
    end
  end

  def start(env, *command)
    clean = { "FLEET_DB_POOLER" => nil, "FLEET_DB_PREPARE" => nil }.merge(env)
    Open3.capture3(clean, "bash", "entrypoint", *command, chdir: @dir)
  end

  it "migrates, then starts the server, with nothing set" do
    out, _, status = start({}, "./bin/rails", "server")
    expect(status).to be_success
    expect(out.lines.map(&:chomp)).to eq([ "rails db:prepare", "rails server" ])
  end

  it "starts without migrating with FLEET_DB_PREPARE=false, and stops on another value" do
    out, _, status = start({ "FLEET_DB_PREPARE" => "false" }, "./bin/rails", "server")
    expect(status).to be_success
    expect(out).not_to include("db:prepare")
    _, err, status = start({ "FLEET_DB_PREPARE" => "yes" }, "./bin/rails", "server")
    expect(status).not_to be_success
    expect(err).to include("FLEET_DB_PREPARE must be true or false")
  end

  it "refuses a transaction pooler unless migrations are off" do
    [ {}, { "FLEET_DB_PREPARE" => "true" } ].each do |prepare|
      out, err, status = start({ "FLEET_DB_POOLER" => "transaction" }.merge(prepare), "./bin/rails", "server")
      expect(status).not_to be_success
      expect(out).to be_empty
      expect(err).to include("FLEET_DB_POOLER=transaction needs FLEET_DB_PREPARE=false")
    end
    out, _, status = start({ "FLEET_DB_POOLER" => "transaction", "FLEET_DB_PREPARE" => "false" }, "./bin/rails", "server")
    expect(status).to be_success
    expect(out).to include("rails server")
  end

  it "runs any other command as given, such as a one-off migration" do
    out, _, status = start({ "FLEET_DB_POOLER" => "transaction" }, "./bin/rails", "db:prepare")
    expect(status).to be_success
    expect(out.chomp).to eq("rails db:prepare")
  end

  describe "secrets as files" do
    names = %w[SECRET_KEY_BASE FLEET_ENCRYPTION_KEY DATABASE_PASSWORD GOOGLE_CLIENT_SECRET FLEET_SMTP_PASSWORD]
    unset = (names + %w[FLEET_TLS_CERT_BASE64 FLEET_TLS_KEY_BASE64]).flat_map { |name| [ name, "#{name}_FILE" ] }.to_h { |name| [ name, nil ] }

    def file(name, content) = File.join(@dir, name).tap { |path| File.write(path, content) }

    # What a command started through the entrypoint sees of the setting and of its NAME_FILE.
    define_method(:seen) do |env, name|
      start(unset.merge(env), "ruby", "-e", "print ENV.values_at(*ARGV).inspect", name, "#{name}_FILE")
    end

    names.each do |name|
      it "reads #{name} from #{name}_FILE, without the newline at its end" do
        out, err, status = seen({ "#{name}_FILE" => file("secret", "the value = $x\n") }, name)
        expect(status).to be_success, err
        expect(out).to eq([ "the value = $x", nil ].inspect)
      end

      it "leaves #{name} as it is without a file, also when it is empty" do
        expect(seen({ name => "as before" }, name).first).to eq([ "as before", nil ].inspect)
        expect(seen({ name => "" }, name).first).to eq([ "", nil ].inspect)
      end
    end

    it "passes PEM files on as the base64 settings that ServerTls reads" do
      pem = "-----BEGIN CERTIFICATE-----\n#{'A' * 64}\n-----END CERTIFICATE-----\n" * 3
      %w[CERT KEY].each do |part|
        out, = seen({ "FLEET_TLS_#{part}_FILE" => file("pem", pem) }, "FLEET_TLS_#{part}_BASE64")
        expect(out).to eq([ Base64.strict_encode64(pem), nil ].inspect)
      end
    end

    it "takes, of two keys, the one of the certificate, so that a replacement that was cut off can start (put_pair in ops/compose/fleet)" do
      keys = [ OpenSSL::PKey::EC.generate("prime256v1").private_to_pem, OpenSSL::PKey::RSA.new(2048).to_pem, OpenSSL::PKey::EC.generate("prime256v1").to_pem ]
      certificate = lambda do |key|
        OpenSSL::X509::Certificate.new.tap do |cert|
          cert.public_key = key
          cert.not_before = cert.not_after = Time.now
          cert.sign(key, OpenSSL::Digest.new("SHA256"))
        end.to_pem
      end
      taken = lambda do |cert, pem|
        out, err, status = seen({ "FLEET_TLS_CERT_FILE" => file("cert", cert), "FLEET_TLS_KEY_FILE" => file("key", pem) }, "FLEET_TLS_KEY_BASE64")
        expect(status).to be_success, err
        Base64.strict_decode64(JSON.parse(out.sub("nil", "null")).first)
      end
      keys.each { |key| expect(taken[certificate[OpenSSL::PKey.read(key)], keys.join("\n")]).to eq(key) }
      other = certificate[OpenSSL::PKey::EC.generate("prime256v1")]
      expect(taken[other, keys.join]).to eq(keys.join) # none belongs: ServerTls refuses the first
      expect(taken["not a certificate", keys.join]).to eq(keys.join)
    end

    it "stops when a value is given both ways, and never prints it" do
      out, err, status = seen({ "SECRET_KEY_BASE_FILE" => file("secret", "from the file"), "SECRET_KEY_BASE" => "from the variable" }, "SECRET_KEY_BASE")
      expect(status).not_to be_success
      expect(out).to be_empty
      expect(err).to eq("set SECRET_KEY_BASE or SECRET_KEY_BASE_FILE, not both\n")
    end

    it "stops on a file that is missing, empty, or a directory, and names the setting" do
      [ File.join(@dir, "nowhere"), file("empty", ""), @dir ].each do |path|
        out, err, status = seen({ "DATABASE_PASSWORD_FILE" => path }, "DATABASE_PASSWORD")
        expect(status).not_to be_success
        expect(out).to be_empty
        expect(err).to include("DATABASE_PASSWORD_FILE names a file that is missing, empty, or not readable").and include(path)
      end
    end

    it "stops on a file with nothing but empty lines" do
      out, err, status = seen({ "DATABASE_PASSWORD_FILE" => file("newline", "\n\n") }, "DATABASE_PASSWORD")
      expect(status).not_to be_success
      expect(out).to be_empty
      expect(err).to include("DATABASE_PASSWORD_FILE names a file that holds nothing but an empty line")
    end

    it "reads no other setting from a file" do
      out, = start(unset.merge("GOOGLE_CLIENT_ID" => nil, "GOOGLE_CLIENT_ID_FILE" => file("id", "x")), "ruby", "-e", "p ENV['GOOGLE_CLIENT_ID']")
      expect(out).to eq("nil\n")
    end
  end
end
