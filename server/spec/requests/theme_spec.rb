require "rails_helper"

# The operator's choice of theme (UX-DARK #540, FR-6.1): written on <html> by the server, so the first paint is right.
RSpec.describe "Theme", type: :request do
  let(:turbo) { { "Accept" => "text/vnd.turbo-stream.html, text/html, application/xhtml+xml" } }

  def shown = [ page.at_css("html")["data-theme"], page.at_css("meta[name='color-scheme']")["content"] ]

  def pressed = page.css("#theme button[aria-pressed='true']").map(&:text)

  context "when signed in", :signed_in do
    let(:operator) { Operator.find_by!(email: "operator@example.com") }

    it "follows the system until the operator chooses" do
      get "/hosts"
      expect(shown).to eq([ "system", "light dark" ])
      expect(page.css("header.rail .account #theme button").map { |button| [ button.text, button["value"], button["aria-pressed"] ] })
        .to eq([ %w[System system true], %w[Light light false], %w[Dark dark false] ])
      expect(page.css("#theme [autofocus]")).to be_empty
      expect(page.at_css("#theme .theme").then { |node| [ node["role"], node["aria-label"] ] }).to eq(%w[group Theme])
    end

    it "keeps the choice, and draws every page in it from the start" do
      { "dark" => "dark", "light" => "light", "system" => "light dark" }.each do |theme, scheme|
        patch "/settings/theme", params: { theme: }, headers: { "Referer" => "http://#{host}/tasks?status=failed" }
        expect(response).to redirect_to("/tasks?status=failed")
        expect(operator.reload.theme).to eq(theme)
        %w[/ /tasks /settings].each do |path|
          get path
          expect(shown).to eq([ theme, scheme ]), path
          expect(pressed).to eq([ theme.capitalize ])
        end
      end
    end

    it "answers Turbo with the control only, so the page keeps what is typed in it" do
      patch "/settings/theme", params: { theme: "dark" }, headers: turbo
      expect(response.media_type).to eq("text/vnd.turbo-stream.html")
      stream = Nokogiri::HTML5.fragment(response.body).at_css("turbo-stream")
      expect(stream.then { |node| [ node["action"], node["target"] ] }).to eq(%w[replace theme])
      form = Nokogiri::HTML5.fragment(stream.at_css("template").inner_html).at_css("form#theme")
      expect(form.then { |node| [ node["data-controller"], node["data-theme-choice-value"] ] }).to eq(%w[theme dark])
      expect(form.css("[aria-pressed='true'], [autofocus]").map(&:text)).to eq(%w[Dark]) # the focus goes back to it
    end

    # Turbo and the browser bring back copies of pages with an earlier theme: the version tells which is newer.
    it "gives each page the version of the choice it shows, newer with each choice and sign-in" do
      version = -> { page.at_css("#theme")["data-theme-version-value"].to_i }
      get "/hosts"
      first = version.call
      get "/tasks"
      expect(version.call).to eq(first)
      travel 1.second do
        patch "/settings/theme", params: { theme: "dark" }
        get "/hosts"
        expect(version.call).to be > first
      end
      travel(2.seconds) { expect { sign_in_with_google }.to change { operator.reload.updated_at } }
    end

    # Without a script a choice loads the page again. One that answers a form would be lost, with a secret shown once.
    it "needs a script on a page that answers a form or shows a secret, and on no other" do
      %w[/ /hosts/new /settings/second-factor].each do |path|
        get path
        expect(page.at_css("#theme")["class"]).to be_nil, path
      end
      sign_in_with_google # the authenticator's key, shown on a GET
      get "/settings/second-factor/setup"
      expect(page.at_css("#totp_key")).to be_present
      expect(page.at_css("#theme")["class"]).to eq("needs-script")
      post "/hosts", params: { host: { name: "Media server", hostname: "vm-01.example.lan" } }
      expect(response).to have_http_status(:created).or have_http_status(:ok)
      expect(page.at_css("#theme")["class"]).to eq("needs-script")
      expect(Rails.root.join("app/assets/stylesheets/application.css").read).to include("@media (scripting: none) { .needs-script { display: none; } }")
    end

    it "keeps every page that shows a one-time value out of Turbo's cache, which leaves the control out there" do
      once = Rails.root.glob("app/views/**/*.erb").select { |path| path.read.match?(/shown only once|only now|shown once\."|id="(totp_key|recovery_codes)"/) }
      expect(once.map { |path| path.relative_path_from(Rails.root.join("app/views")).to_s })
        .to contain_exactly("alert_destinations/secret.html.erb", "hosts/token.html.erb", "second_factors/recovery_codes.html.erb", "second_factors/setup.html.erb", "service_credentials/secret.html.erb")
      expect(once.map(&:read)).to all(include("turbo_exempts_page_from_cache"))
    end

    it "refuses any other value" do
      [ { theme: "sepia" }, { theme: [ "dark" ] }, { theme: { dark: "1" } }, {} ].each do |params|
        patch("/settings/theme", params:)
        expect(response).to have_http_status(:unprocessable_content)
      end
      expect(operator.reload.theme).to eq("system")
      expect { operator.update_column(:theme, "sepia") }.to raise_error(ActiveRecord::StatementInvalid, /operators_theme_valid/)
    end

    it "goes to the overview when the page it came from is not this site's" do
      patch "/settings/theme", params: { theme: "dark" }, headers: { "Referer" => "https://elsewhere.example.test/x" }
      expect(response).to redirect_to("/")
    end

    it "changes the operator's own choice only, and leaves no audit entry" do
      other = Operator.create!(google_uid: "other", email: "other@example.com")
      expect { patch "/settings/theme", params: { theme: "dark", id: other.id, operator_id: other.id } }.not_to change(AuditEntry, :count)
      expect([ operator.reload.theme, other.reload.theme ]).to eq(%w[dark system])
    end

    it "goes back to the system's after signing out" do
      operator.update!(theme: "dark")
      delete "/sign_out"
      follow_redirect!
      expect(shown).to eq([ "system", "light dark" ])
      expect(page.at_css(".door").then { |node| [ node["data-controller"], node["data-theme-choice-value"] ] }).to eq(%w[theme system])
    end
  end

  # The privacy page is the same for everyone: it does not look at who is signed in.
  it "follows the system on the pages for someone not signed in" do
    { "/sign_in" => ".door", "/privacy" => ".plain-head" }.each do |path, holder|
      get path
      expect(shown).to eq([ "system", "light dark" ])
      expect(page.at_css(holder)["data-theme-choice-value"]).to eq("system")
      expect(page.at_css(holder)["data-theme-version-value"]).to be_nil
      expect(page.at_css("#theme")).to be_nil
    end
  end

  it "is changed by a signed-in operator only" do
    patch "/settings/theme", params: { theme: "dark" }
    expect(response).to redirect_to("/sign_in")
  end
end
