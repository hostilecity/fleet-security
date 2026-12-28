require "rails_helper"

# The exceptions pages (CIS-EXCEPTIONS #550, FR-6.6, ADR 0044; approved mockups docs/mockups/enterprise/exceptions.html and
# exception-new.html), and the marks an exception leaves on the host's and the rule's pages.
RSpec.describe "Exceptions", :signed_in, type: :request do
  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let!(:rules) { compliance_rules(2) }
  let(:rule) { rules["low"].first }
  let(:title) { rule.current_version.title }
  let(:today) { Date.current }
  let(:reason) { "nginx is what these hosts are for." }
  let(:next_month) { (today + 30).iso8601 }

  def words(node) = node.text.squish
  def cell_words(node) = node.xpath(".//text()").map(&:text).join(" ").squish # its spans and lines apart
  def long(date) = date.strftime("%-d %B %Y")
  def failing_host!(name, tags: [], result: "fail") = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan", tags:).first.tap { |host| cis_results!(host, rule => result) }

  def exception!(actor: operator, rule: self.rule, days: 30, now: Time.current, **target)
    outcome = CisExceptions.record!(rule:, actor:, params: { **target, reason:, expires_on: (now.to_date + days).iso8601 }, now:, stepped_up: true)
    expect(outcome.errors).to eq({})
    CisExceptions::Recount.drain!
    outcome.exception
  end

  def raise_severity(to)
    CisRule.with_write_lock { CisRule.define!(CisRules::Definition.from_h(cis_rule_hash(key: rule.key, title:, severity: to)), actor: operator) }
    CisExceptions::Recount.drain!
  end

  def rows = page.css("#exceptions tbody tr").map { |tr| tr.css("th, td").map { |cell| cell_words(cell) } }

  describe "the list" do
    it "has nothing to list at first, and leads to the form" do
      get "/compliance/exceptions"
      expect(words(page.at_css("#no_exceptions"))).to start_with("No exceptions.")
      expect(page.at_css(".page-head .actions a")["href"]).to eq("/compliance/exceptions/new")
      expect(page.css("#exception_views a").map { |a| words(a) }).to eq(%w[Current0 Ended0])
      expect(page.at_css("nav[aria-label=Main] a[aria-current=page]").text).to eq("Exceptions")
    end

    it "puts those that need a decision first, then the newest, with their hosts, author and what to do" do
      web = failing_host!("Web 01", tags: %w[web])
      other = rules["high"].first
      lasting = exception!(tag: "web")
      ending = exception!(rule: other, host_id: web.id, days: 5, actor: Audit::SYSTEM)
      suspended = exception!(tag: "lab", now: 3.days.ago)
      failing_host!("Lab 01", tags: %w[lab])
      raise_severity("medium") # suspends both of this rule's
      CisExceptions.end!(lasting, actor: operator)
      newest = exception!(tag: "web", days: 100)

      get "/compliance/exceptions"
      day = Time.current.strftime("%-d %B")
      expect(rows).to eq([
        [ "2 need a decision" ],
        [ "#{title} Debian 13 Severity rose to medium on #{day}, so 1 host counts as failing again", "lab", "0", "#{long(suspended.expires_on)} #{operator.display_name}", "Suspended Review" ],
        [ "#{other.current_version.title} Debian 13 #{reason}", "Web 01", "0", "#{long(ending.expires_on)} Command line", "Ends in 5 days Extend" ],
        [ "1 in force" ],
        [ "#{title} Debian 13 #{reason}", "web", "1", "#{long(newest.expires_on)} #{operator.display_name}", "Change" ]
      ])
      expect(page.at_css("#cis_exception_#{ending.id} td a")["href"]).to eq("/hosts/#{web.id}/config#check_#{other.key}")
      expect(page.at_css("#cis_exception_#{suspended.id} td:last-child a").then { |a| [ a["href"], a["aria-label"] ] }).to eq([ "/compliance/exceptions/#{suspended.id}", "Review: #{title}, Debian 13, hosts tagged lab" ])
      expect(words(page.at_css("nav[aria-label=Main] a[aria-current=page]"))).to eq("Exceptions2 due")

      get "/compliance/exceptions", params: { view: "ended" }
      expect(rows).to eq([ [ "#{title} Debian 13 #{reason}", "web", "#{long(today)} #{operator.display_name}", "#{long(today)} Ended by an operator: #{operator.display_name}" ] ])
      get "/compliance/exceptions", params: { rule: other.id }
      expect(rows.size).to eq(2)
      expect(words(page.at_css("#rule_filter"))).to eq("Showing exceptions for “#{other.current_version.title}”. Show every exception")
    end

    it "says when the hosts are still being counted, never 0" do
      failing_host!("Web 01", tags: %w[web])
      CisExceptions.record!(rule:, actor: operator, params: { tag: "web", reason:, expires_on: next_month })
      get "/compliance/exceptions"
      expect(rows.last[2]).to eq("Counting")
    end

    it "counts a suspended one's hosts only while they are few, and leaves the number of a large tag to its own page" do
      stub_const("CisExceptionList::COUNTED", 2)
      few, many, one = exception!(tag: "few"), exception!(tag: "many"), exception!(host_id: failing_host!("One", tags: %w[few many]).id)
      failing_host!("Two", tags: %w[few many])
      failing_host!("Three", tags: %w[many], result: "pass")
      failing_host!("Gone", tags: %w[few]).retire!(actor: operator)
      raise_severity("medium")
      get "/compliance/exceptions"
      note = ->(exception) { words(page.css("#cis_exception_#{exception.id} th .state-note").last)[/so .*/] }
      expect([ few, many, one ].map(&note)).to eq([ "so 2 hosts count as failing again", "so its hosts count as failing again", "so 1 host counts as failing again" ])
      get "/compliance/exceptions/#{many.id}"
      expect(words(page.at_css("#suspended"))).to include("so 2 hosts count as failing again")
    end

    it "says which distribution each check is for, since two can have one title" do
      failing_host!("Web 01", tags: %w[web])
      twins = define_cis_rules(*{ "debian" => "13", "ubuntu" => "26.04" }.map { |id, version| cis_rule_hash(key: "twin-#{id}", title: "The audit daemon is enabled", applies_to: [ { "distribution" => id, "versions" => [ version ] } ]) },
                               cis_rule_hash(key: "twin-any", title: "The audit daemon is enabled", applies_to: [ { "distribution" => "debian" }, { "distribution" => "ubuntu", "versions" => %w[28.04] } ]))
      names = [ "Debian 13", "Ubuntu 26.04 LTS", "Debian, every release, Ubuntu 28.04" ]
      exceptions = twins.map { |twin| exception!(rule: twin, tag: "web") }
      get "/compliance/exceptions"
      expect(exceptions.map { |exception| page.at_css("#cis_exception_#{exception.id} th .state-note").text }).to eq(names)
      twins.zip(exceptions, names).each do |twin, exception, name|
        get "/compliance/exceptions/new", params: { rule: twin.id }
        expect(words(page.at_css("#check_hint"))).to start_with("#{name}. High. Fails on")
        get "/compliance/exceptions/#{exception.id}"
        expect(page.at_css("#exception dd .state-note").text).to eq(name)
      end
    end

    it "pages by keyset, in a fixed number of statements" do
      stub_const("CisExceptionList::PER_PAGE", 2)
      ids = [ exception!(tag: "a"), exception!(tag: "b", days: 3), exception!(tag: "c"), exception!(tag: "d", days: 7), exception!(tag: "e") ].map(&:id)
      shown = -> { page.css("#exceptions tbody tr[id]").map { |tr| tr["id"].delete_prefix("cis_exception_").to_i } }
      get "/compliance/exceptions"
      expect(shown.call).to eq(ids.values_at(3, 1))
      few = count_queries { get "/compliance/exceptions" }
      get page.at_css("#exceptions_pager a[rel=next]")["href"]
      expect(shown.call).to eq(ids.values_at(4, 2))
      expect(rows.first).to eq([ "3 in force" ])
      get page.at_css("#exceptions_pager a[rel=next]")["href"]
      expect(shown.call).to eq([ ids[0] ])
      get page.at_css("#exceptions_pager a[rel=prev]")["href"]
      expect(shown.call).to eq(ids.values_at(4, 2))
      stub_const("CisExceptionList::PER_PAGE", 50)
      expect(count_queries { get "/compliance/exceptions" }).to eq(few)
      get "/compliance/exceptions", params: { after: "nonsense", rule: "x", view: [ "ended" ] }
      expect(shown.call).to eq(ids.values_at(3, 1, 4, 2, 0))
    end
  end

  describe "adding one" do
    it "starts from the check and the place it was opened from, and says what it would cover" do
      hosts = Array.new(12) { |i| failing_host!("Web #{format('%02d', i)}", tags: %w[web]) }
      get "/compliance/exceptions/new", params: { rule: rule.id, tag: "web" }
      expect(page.at_css("select[name=rule] option[selected]").text).to eq(title)
      expect(page.at_css("select[name=tag] option[selected]").text).to eq("web")
      expect(words(page.at_css("#check_hint"))).to eq("Debian 13. Low. Fails on 12 hosts.")
      expect(cell_words(page.at_css("#effect"))).to eq("Applies to 12 hosts now #{hosts.first(10).map(&:name).join(' ')} and 2 more They still show as failing, marked excepted. The pass rate without exceptions does not change.")
      expect(page.at_css("input[name=expires_on]").to_h).to include("min" => today.iso8601, "max" => (today + 365).iso8601)
      expect(page.at_css("#second_factor_code")).to be_nil

      get "/compliance/exceptions/new", params: { rule: rule.id, host_id: hosts.first.id }
      expect(page.at_css("input[name=host]")["value"]).to eq("Web 00")
      expect(page.at_css("#to_host")["checked"]).to be_present
      expect(words(page.at_css("#effect_heading"))).to eq("Applies to 1 host now")
    end

    it "answers the form's choices with what they cover, and writes nothing" do
      failing_host!("Web 01", tags: %w[web])
      expect do
        get "/compliance/exceptions/effect", params: { rule: rule.id, to: "tag", tag: "web", reason: "never read" }
        expect(response.media_type).to eq("text/vnd.turbo-stream.html")
        expect(response.body).to include("Fails on 1 host.", "Applies to 1 host now", '<option value="Web 01">web-01.example.lan</option>')
        get "/compliance/exceptions/effect", params: { rule: rule.id, to: "tag", tag: "none" }
        expect(response.body).to include("Applies to 0 hosts now", "does not fail on a host with this tag now")
        get "/compliance/exceptions/effect", params: { rule: "x", to: "host", host: "Web 01" }
        expect(response.body).to include("Choose a check and where it applies")
      end.not_to change(CisException, :count)
    end

    it "adds one for a tag, and one for a host by its name or hostname" do
      web = failing_host!("Web 01", tags: %w[web])
      post "/compliance/exceptions", params: { rule: rule.id, to: "tag", tag: "web", host: "Web 01", reason:, expires_on: next_month }
      expect(response).to redirect_to("/compliance/exceptions")
      expect(flash[:notice]).to eq("Exception added for hosts tagged web.")
      expect(CisException.last).to have_attributes(tag: "web", host_id: nil, created_by: operator, reason:)
      [ "web 01", " WEB-01.example.lan. " ].zip(rules["high"]).each do |typed, check|
        post "/compliance/exceptions", params: { rule: check.id, to: "host", tag: "web", host: typed, reason:, expires_on: next_month }
        expect(CisException.last).to have_attributes(tag: nil, host_id: web.id, cis_rule: check), typed
      end
    end

    it "keeps what was typed and says what is wrong beside each field, saving nothing" do
      failing_host!("Web 01")
      failing_host!("web 01").update_columns(hostname: "web-02.example.lan")
      send = ->(**params) { post "/compliance/exceptions", params: { rule: rule.id, to: "tag", tag: "web", reason:, expires_on: next_month }.merge(params) }
      expect do
        send.(reason: "short", expires_on: (today + 366).iso8601)
        expect(response).to have_http_status(:unprocessable_content)
        expect(words(page.at_css("#exception_errors"))).to eq("Nothing was saved. There are 2 problems below.")
        expect(words(page.at_css("#reason_error"))).to include("at least 10 characters")
        expect(words(page.at_css("#expires_on_error"))).to eq("Pick a date up to #{long(today + 365)}, one year from today.")
        expect(page.at_css("textarea[name=reason]").text.strip).to eq("short")
        expect(page.at_css("select[name=tag] option[selected]").text).to eq("web") # kept, though no host has it
        expect(page.css("[autofocus]").map { |field| field["id"] }).to eq([ "reason" ]) # the first with a problem
        send.(rule: "")
        expect(page.css("[autofocus]").map { |field| field["id"] }).to eq([ "rule" ])
        expect(words(page.at_css("#rule_error"))).to eq("Choose a check.")
        { "" => "Type a host's name or hostname.", "nowhere" => "No host in the fleet has this name or hostname.", "Web 01" => "2 hosts are called Web 01. Use the hostname, or start from the host's own page." }.each do |typed, problem|
          send.(to: "host", host: typed)
          expect(words(page.at_css("#target_error"))).to eq(problem)
          expect(page.css("[aria-invalid], [autofocus]").map { |field| field["id"] }).to eq([ "host" ])
        end
        send.(tag: "")
        expect(page.css("[aria-invalid], [autofocus]").map { |field| field["id"] }).to eq([ "tag" ])
        expect(words(page.at_css("#target_error"))).to eq("Choose one host or one tag.")
      end.not_to change(CisException, :count)
      host = Host.find_by!(hostname: "web-02.example.lan")
      send.(to: "host", host: "web 01", host_id: host.id) # from the host's own page, so which one is known
      expect(CisException.last.host_id).to eq(host.id)
      send.(to: "host", host: "web-02.example.lan")
      expect(words(page.at_css("#target_error"))).to start_with("This check already has an exception there.")
    end

    it "asks for a code past 10 in 15 minutes, and takes it with the form" do
      9.times { |i| exception!(tag: "t#{i}") }
      send = ->(**params) { post "/compliance/exceptions", params: { rule: rule.id, to: "tag", reason:, expires_on: next_month }.merge(params) }
      send.(tag: "t9")
      expect(response).to have_http_status(:found)
      get "/compliance/exceptions/new"
      expect(words(page.at_css(".stepup"))).to include("You have no second factor")
      secret, = enrol_second_factor(operator)
      send.(tag: "t10")
      expect(response).to have_http_status(:forbidden)
      expect(page.at_css("#second_factor_code")).to be_present
      expect(page.at_css("textarea[name=reason]").text.strip).to eq(reason)
      expect(CisException.where(tag: "t10")).not_to exist
      send.(tag: "t10", second_factor_code: totp_code(secret))
      expect(response).to redirect_to("/compliance/exceptions")
      expect(AuditEntry.where(action: Audit::Actions::SECOND_FACTOR_STEP_UP_PASSED).last.changeset["purpose"]).to eq("add_exceptions")
    end
  end

  # Requests at the same time (review of #621): the page sees 9 and asks for no code, and others are saved before the service
  # counts under the operator's lock. The first call for the check stands for the page's, so the timing is the same each run.
  describe "when others are saved between the page's count and the lock" do
    before { 9.times { |i| exception!(tag: "t#{i}") } }

    def meanwhile(method)
      original = CisExceptions.method(method)
      allow(CisExceptions).to receive(method) do |*args, **options|
        allow(CisExceptions).to receive(method, &original)
        3.times { |i| exception!(tag: "other#{i}") }
        original.call(*args, **options)
      end
    end

    it "refuses the new one without a code, and takes it with one" do
      secret, = enrol_second_factor(operator)
      fields = { rule: rule.id, to: "tag", tag: "over", reason:, expires_on: next_month }
      meanwhile(:record!)
      post "/compliance/exceptions", params: fields
      expect(response).to have_http_status(:forbidden)
      expect(CisExceptions.recent_count(operator)).to eq(12)
      expect(CisException.where(tag: "over")).not_to exist
      expect(page.at_css("#second_factor_code")["autofocus"]).to be_present
      expect(page.at_css("textarea[name=reason]").text.strip).to eq(reason)
      post "/compliance/exceptions", params: { **fields, second_factor_code: totp_code(secret) }
      expect(CisException.where(tag: "over")).to exist
    end

    it "refuses a renewal without a code, and leaves the exception as it was" do
      enrol_second_factor(operator)
      old = exception!(tag: "old", now: 100.days.ago)
      old.update_columns(expires_on: today + 5)
      meanwhile(:save!)
      post "/compliance/exceptions/#{old.id}", params: { reason:, expires_on: (today + 365).iso8601 }
      expect(response).to have_http_status(:forbidden)
      expect(page.at_css("#second_factor_code")).to be_present
      expect(old.reload).to have_attributes(ended_at: nil, expires_on: today + 5)
      expect(CisExceptions.recent_count(operator)).to eq(12)
    end

    it "takes it without another code while this session's window is open" do
      enrol_second_factor(operator)
      OperatorSession.where(operator:).update_all(second_factor_passed_at: 1.minute.ago)
      meanwhile(:record!)
      post "/compliance/exceptions", params: { rule: rule.id, to: "tag", tag: "over", reason:, expires_on: next_month }
      expect(response).to redirect_to("/compliance/exceptions")
    end
  end

  describe "changing, renewing and ending one" do
    it "corrects the reason after the limit was lowered, without renewing it or asking for another day" do
      long_one = exception!(tag: "long", days: 365)
      ending = exception!(tag: "ending", days: 45, now: 20.days.ago)
      allow(CisExceptions).to receive(:max_days).and_return(30)
      get "/compliance/exceptions/#{long_one.id}"
      expect(page.at_css("input[name=expires_on]")["max"]).to eq(long_one.expires_on.iso8601) # or the browser refuses the form
      expect(words(page.at_css("#expires_on_hint"))).to eq("Up to #{long(today + 30)}, or as it is.")
      [ long_one, ending ].each do |exception|
        post "/compliance/exceptions/#{exception.id}", params: { reason: "A corrected reason.", expires_on: exception.expires_on.iso8601 }
        expect(flash[:notice]).to start_with("Exception changed for")
        expect(exception.reload).to have_attributes(reason: "A corrected reason.", ended_at: nil)
      end
      expect(CisException.count).to eq(2)
      # Another day is held to the limit, and a suspended one is renewed whatever its day.
      post "/compliance/exceptions/#{long_one.id}", params: { reason:, expires_on: (long_one.expires_on - 1).iso8601 }
      expect(words(page.at_css("#expires_on_error"))).to eq("Pick a date up to #{long(today + 30)}, 30 days from today.")
      raise_severity("high")
      post "/compliance/exceptions/#{ending.id}", params: { reason:, expires_on: ending.expires_on.iso8601 }
      expect(ending.reload.ended_why).to eq("replaced")
    end

    it "changes one within its limit, renews it past that, and ends it" do
      exception = exception!(tag: "web", now: 100.days.ago, days: 120)
      get "/compliance/exceptions/#{exception.id}"
      expect(words(page.at_css("h1"))).to eq("Change an exception")
      post "/compliance/exceptions/#{exception.id}", params: { reason: "A better reason.", expires_on: exception.expires_on.iso8601 }
      expect(flash[:notice]).to eq("Exception changed for hosts tagged web, until #{long(exception.expires_on)}.")
      expect(exception.reload).to have_attributes(reason: "A better reason.", ended_at: nil)

      last = today + 365
      post "/compliance/exceptions/#{exception.id}", params: { reason: "A better reason.", expires_on: last.iso8601 }
      expect(flash[:notice]).to eq("Exception renewed for hosts tagged web, until #{long(last)}.")
      renewed = CisException.current.sole
      expect(exception.reload.ended_why).to eq("replaced")
      get "/compliance/exceptions/#{exception.id}"
      expect(words(page.at_css("#exception_ended"))).to include("Replaced by a new exception")
      expect(page.css("#exception_form, #end_form")).to be_empty

      post "/compliance/exceptions/#{renewed.id}/end"
      expect(flash[:notice]).to eq("Exception ended for hosts tagged web.")
      expect(renewed.reload).to have_attributes(ended_why: "operator", ended_by: operator)
      post "/compliance/exceptions/#{renewed.id}/end"
      expect(response).to have_http_status(:unprocessable_content)
      expect(words(page.at_css("#exception_errors"))).to eq("Nothing was saved. This exception has already ended (ended by an operator).")
      expect(page.at_css("#exception_errors").to_h).to include("tabindex" => "-1", "autofocus" => anything)
    end

    it "shows a suspended one with what changed, and renewing accepts the severity" do
      failing_host!("Web 01", tags: %w[web])
      exception = exception!(tag: "web")
      raise_severity("high")
      get "/compliance/exceptions/#{exception.id}"
      expect(words(page.at_css("h1"))).to eq("Review an exception")
      expect(words(page.at_css("#suspended"))).to eq("Severity rose to high on #{Time.current.strftime('%-d %B')}, so 1 host counts as failing again. It was added when the check was low. Renew it to except the check as high, or end it.")
      post "/compliance/exceptions/#{exception.id}", params: { reason: exception.reason, expires_on: exception.expires_on.iso8601 }
      expect(CisException.current.sole).to have_attributes(severity: "high", suspended_at: nil)
    end

    it "keeps the page with the problem when a change is refused" do
      exception = exception!(tag: "web")
      post "/compliance/exceptions/#{exception.id}", params: { reason: "short", expires_on: "" }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.css(".error-text").size).to eq(2)
      expect(exception.reload.reason).to eq(reason)
      get "/compliance/exceptions/999999"
      expect(response).to have_http_status(:not_found)
    end
  end

  describe "the marks it leaves" do
    it "marks the check on the host's page, still failing, with the pass rate both ways and a way to add one elsewhere" do
      other = rules["low"].last
      host = enrolled_host(name: "Web 01", tags: %w[web]).first
      record_inventory(host)
      host_config!(host)
      cis_results!(host, rule => "fail", other => "fail", rules["high"].first => "pass", rules["high"].last => "pass")
      exception = exception!(tag: "web")
      get "/hosts/#{host.id}/config"
      check = page.at_css("#check_#{rule.key}")
      expect(words(check.at_css("td"))).to eq("Fail")
      expect(words(check.at_css(".excepted"))).to eq("Excepted until #{long(exception.expires_on)} for hosts tagged web: #{reason}")
      expect(check.at_css(".excepted a")["href"]).to eq("/compliance/exceptions/#{exception.id}")
      expect(words(page.at_css("#results_section"))).to include("This host passes 2 of 4 checks (50%; 75% with 1 excepted failure).")
      # One row in the opened Remediation, not a link under every failure.
      expect(page.css("#results_section a").map { |a| a["href"] }.grep(/exceptions\/new/)).to eq([ "/compliance/exceptions/new?host_id=#{host.id}&rule=#{other.id}" ])
      expect(page.css("#check_#{other.key} details.fix:not([open]) a").map(&:text)).to eq([ "Add exception" ])

      get "/rules/#{rule.id}"
      expect(words(page.at_css("#excepted"))).to eq("1 host excepted. It counts as failing too.")
      second = enrolled_host(name: "Web 02", tags: %w[web]).first
      cis_results!(second, rule => "fail")
      get "/rules/#{rule.id}"
      expect(words(page.at_css("#excepted"))).to eq("2 hosts excepted. They count as failing too.")
    end
  end
end
