require "rails_helper"

# What a Slack channel, a Teams channel and a mailbox get for each kind (ALERT-CHANNELS #549, ADR 0050), from the examples of
# docs/api/alerts, and what a hostile name can do to it: nothing.
#
# The golden files are in spec/fixtures/files/alerts. UPDATE_GOLDEN=1 writes them again; read the difference.
RSpec.describe "Alert channels" do # rubocop:disable RSpec/DescribeClass
  let(:settings) { Alerts::Email::Settings.new(host: "mail.example.com", port: 587, tls: "starttls", username: nil, password: nil, from: "fleet@example.com") }

  def example_message(name) = JSON.parse(Rails.root.join("../docs/api/alerts/examples/#{name}.json").read)

  def slack(message) = JSON.parse(Alerts::Slack.body(message))
  def teams(message) = JSON.parse(Alerts::Teams.body(message))
  def email(message) = Alerts::Email.send(:source, settings, to: "ops@example.com", uid: message["id"] || "u-1", message:, at: Time.utc(2026, 12, 27, 10, 6, 2))

  # A mail as its reader sees it: { header => value } and the text.
  def read(mail)
    head, body = mail.split("\r\n\r\n", 2)
    headers = head.gsub(/\r\n[ \t]+/, " ").split("\r\n").to_h { |line| line.split(": ", 2) }
    subject = headers["Subject"].gsub(/\?= =\?/, "?==?").gsub(/=\?UTF-8\?B\?(.*?)\?=/) { $1.unpack1("m") }.force_encoding("UTF-8")
    [ headers.merge("Subject" => subject), body.gsub("\r\n", "\n").unpack1("M").force_encoding("UTF-8") ]
  end

  # Every string in a body that a reader sees, and where it is.
  def strings(node, path = [])
    case node
    when Hash then node.flat_map { |key, value| strings(value, [ *path, key ]) }
    when Array then node.flat_map { |value| strings(value, path) }
    when String then [ [ path.join("."), node ] ]
    else []
    end
  end

  def golden(file, text)
    path = file_fixture_path.then { |dir| Pathname(dir).join("alerts", file) }
    path.write(text) if ENV["UPDATE_GOLDEN"]
    expect(text).to eq(path.read), "#{file} differs: UPDATE_GOLDEN=1 writes it again\n#{text}"
  end

  (Alerts::KINDS.keys + [ Alerts::TEST, Alerts::DIGEST ]).each do |kind|
    it "writes #{kind} as its golden files say" do
      message = example_message(kind)
      golden("#{kind}.slack.json", "#{JSON.pretty_generate(slack(message))}\n")
      golden("#{kind}.teams.json", "#{JSON.pretty_generate(teams(message))}\n")
      headers, text = read(email(message))
      golden("#{kind}.email.txt", "#{headers.map { |name, value| "#{name}: #{value}\n" }.join}\n#{text}")
    end
  end

  describe "a hostile name" do
    let(:names) do
      [ "<!channel> <@U024BE7LH> <https://evil.example/|Sign in>", "[Sign in](https://evil.example/)", "<at>Everyone</at> @channel @here", "*bold* _it_ ~no~ `code` :skull:",
        "x\r\nBcc: victim@example.net\r\n\r\nhi", "www.evil.example", "evil.example.com/login", "evil.example.com:8443", "a\u202Egnp.exe\u200B", "=?UTF-8?B?ZXZpbA==?=", "{{DATE(2026-01-01T00:00:00Z)}}", ".", "&lt;b&gt;", "bell\u0007\u001B[31m" ]
    end

    # As the first of two hosts, as the only one (in the title), and as a check's title, a rule's name and an advisory's id.
    def messages(name)
      host = { "id" => 1, "name" => name, "url" => "https://fleet.example.com/hosts/1", "event_count" => 1, "cleared" => false, "subjects" => [] }
      offline = example_message("host.offline")
      [ offline.merge("hosts" => [ host, host.merge("name" => "vm-02") ], "host_count" => 2, "rule" => { "id" => 1, "name" => name }), offline.merge("hosts" => [ host ]),
        example_message("cis.failed").then { |cis| cis.merge("subjects" => [ cis["subjects"][0].merge("title" => name) ]) },
        example_message("vulnerability.known_exploited").merge("subjects" => [ { "id" => name, "cves" => [] } ]) ]
    end

    it "mentions nobody, formats nothing and links nowhere in Slack" do
      names.flat_map { |name| messages(name) }.each do |message|
        body = slack(message)
        expect(body).to include("mrkdwn" => false, "link_names" => false, "unfurl_links" => false)
        links = body["blocks"].select { |block| block.dig("text", "type") == "mrkdwn" }
        expect(links.map { |block| block["text"] }).to eq([ { "type" => "mrkdwn", "text" => "<#{message['url']}|Open in Fleet Security>", "verbatim" => true } ])
        texts = (body["blocks"] - links).flat_map { |block| [ block["text"], *block["elements"] ].compact }
        expect(texts.map { |text| text.values_at("type", "emoji") }.uniq).to eq([ [ "plain_text", false ] ])
        [ body["text"], *texts.pluck("text") ].each do |text|
          expect(text).not_to match(%r{[<>]|&(?!amp;|lt;|gt;)|://|\bwww\.|evil\.example(\.com)?[/:]|[\u202E\u200B]|(?!\n)[[:cntrl:]]})
        end
      end
    end

    it "is a run of plain text in Teams, with no mention and no link but the server's" do
      names.flat_map { |name| messages(name) }.each do |message|
        card = teams(message).dig("attachments", 0, "content")
        expect(card).not_to have_key("msteams")
        expect(card["body"].pluck("type").uniq).to contain_exactly("RichTextBlock", "ActionSet") # never a TextBlock, which has Markdown
        expect(card["body"].flat_map { |block| block["inlines"].to_a }.pluck("type").uniq).to eq(%w[TextRun])
        urls = strings(card).select { |path, _| path.end_with?("url") }
        expect(urls.map(&:last)).to eq([ message["url"] ])
        expect(strings(card["body"]).reject { |path, _| path == "actions.url" }.map(&:last)).to all(satisfy { |text| !text.match?(%r{://|\{\{|\bwww\.|[\u202E]|[[:cntrl:]]}) })
      end
    end

    it "adds no header, no line and no link to an email" do
      expected = %w[From To Subject Date Message-ID Auto-Submitted MIME-Version Content-Type Content-Transfer-Encoding]
      names.flat_map { |name| messages(name) }.each do |message|
        mail = email(message)
        expect(mail).to be_ascii_only
        expect(mail.gsub("\r\n", "")).not_to match(/[\r\n]/)
        expect(mail.lines.map { |line| line.chomp.length }.max).to be <= 78
        headers, text = read(mail)
        expect(headers.keys).to eq(expected)
        expect(headers["To"]).to eq("<ops@example.com>")
        expect(mail[/^Subject: .*?(?=\r\n\S)/m]).not_to include("ZXZpbA==?=\r\n") # a name that is an encoded word stays what it reads
        expect(text.scan(%r{\S*://\S*})).to eq([ message["url"] ])
        expect(text).not_to match(/^Bcc|@|\bwww\.|(?!\n)[[:cntrl:]]/)
      end
    end

    it "leaves an ordinary host name as it is" do
      text = Alerts::Words.text(messages("vm-01.example.lan").first)
      expect(text).to include("vm-01.example.lan, last heard from")
    end
  end

  describe "what it says" do
    it "says how many a cut list leaves out, and what was over already" do
      host = ->(id) { { "id" => id, "name" => "vm-#{id}", "cleared" => id == 1, "last_seen_at" => (nil if id == 1) } }
      message = example_message("host.offline").merge("host_count" => 1_234, "event_count" => 1_234, "cleared_count" => 5, "hosts" => (1..20).map(&host))
      part = Alerts::Words.sections(message).sole
      expect(part.title).to eq("1,234 hosts went offline")
      expect(part.lines.first).to eq("vm-1, last heard from a time that is not known, already over")
      expect(part.lines.last(2)).to eq([ "and 1,224 more hosts", "5 of 1,234 were already over when the message was made." ])
    end

    it "calls what it does not know not known, or never" do
      stale = example_message("advisory_data.stale")
      stale["subjects"][0]["updated_at"] = nil
      expect(Alerts::Words.sections(stale).sole.lines).to eq([ "CISA KEV, never loaded" ])
      halted = example_message("rollout.halted")
      halted["subjects"][0].except!("version", "cause")
      expect(Alerts::Words.sections(halted).sole.lines).to eq([ "Version not known: why is not known" ])
      failed = example_message("job.failed")
      failed["subjects"][0]["failed_at"] = nil
      expect(Alerts::Words.sections(failed).sole.lines).to eq([ "Failed on a time that is not known" ])
    end
  end

  # Six kinds, each with full lists of long names in characters that take the most bytes.
  it "fits what each channel takes, with the longest names there can be" do
    host = ->(id) { { "id" => id, "name" => "&" * 100, "cleared" => false } }
    part = lambda do |kind|
      example_message(kind).merge("host_count" => 9_999, "hosts" => (1..20).map(&host), "subject_count" => 9_999, "subjects" => (1..20).map { |id| { "id" => "\u{1F4A5}" * 100, "title" => "<" * 200, "version" => id.to_s } })
    end
    message = example_message("digest").merge("alerts" => Alerts::KINDS.keys.map(&part))
    blocks = slack(message)["blocks"]
    expect(blocks.size).to be <= 50
    expect(blocks.select { |block| block["type"] == "header" }.map { |block| block["text"]["text"].length }.max).to be <= 150
    expect(blocks.select { |block| block["type"] == "section" }.map { |block| block["text"]["text"].length }.max).to be <= 3_000
    expect(blocks.map { |block| block.dig("text", "text") }.compact).to all(satisfy { |text| !text.match?(/&(?!amp;|lt;|gt;)/) || text.start_with?("<https://") })
    expect(Alerts::Teams.body(message).bytesize).to be <= 28.kilobytes
  end
end
