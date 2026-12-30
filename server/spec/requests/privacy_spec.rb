require "rails_helper"

# The privacy page: public on the dashboard hostname (Google's OAuth consent screen links to it), linked from the
# sign-in page, and not served on the agent hostname.
RSpec.describe "Privacy page", type: :request do
  it "is readable without signing in, and the sign-in page links to it" do
    get privacy_path
    expect(response).to have_http_status(:ok)
    expect(page.at_css("h1").text).to eq("Privacy")
    expect(page.at_css("title").text).to eq("Privacy · Fleet Security")
    expect(page.at_css("article.privacy").text).to include("Your password stays with Google", "kept permanently", "never passwords")
    expect(page.at_css("article.privacy a[href='/']").text).to eq("Back to Fleet Security")

    get sign_in_path
    expect(page.at_css("footer a[href='/privacy']").text).to eq("Privacy")
  end

  it "is the same page when signed in" do
    allow_operator("operator@example.com")
    sign_in_with_google
    get privacy_path
    expect(response).to have_http_status(:ok)
    expect(page.at_css("h1").text).to eq("Privacy")
  end

  # #433 (ADR 0035): the page names every service the server is set up to send something to.
  it "names Sentry and what an error report holds when SENTRY_DSN is set, and not otherwise" do
    get privacy_path
    expect(page.at_css("article.privacy").text).not_to include("Sentry")

    stub_const("ENV", ENV.to_h.merge("SENTRY_DSN" => "https://key@sentry.example.test/1"))
    get privacy_path
    expect(page.at_css("#error_reports").text).to eq(
      "Sentry receives a report when something goes wrong on the server: the kind of error, where in the code it happened, the address of the page " \
      "and of the page you came from, and your browser's type, language and operating system. It does not receive your network address, your cookies, your sign-in details, or anything you typed (Sentry's privacy policy)."
    )
    expect(page.at_css("#error_reports a")["href"]).to eq("https://sentry.io/privacy/")
    expect(page.at_css("article.privacy > p.muted").text).to eq("Last updated 29 December 2026")
  end

  it "says that alerts about the machines go where the administrator chose (#548)" do
    get privacy_path
    expect(page.at_css("#alerts").text).to include("the addresses the administrator chose", "Nothing about your account here is in them")
  end

  # FR-6.15: what the review of the security documents (#645) and the views, exports and alerts since then left out.
  it "names what is kept of a person's choices and exports, of the machines, and of alerts" do
    get privacy_path
    said = page.at_css("article.privacy").text.squish
    expect(page.at_css("#second_factor").text).to include("its key, encrypted", "cannot be read back")
    expect(page.at_css("#setup_dismissed").text).to include("when you put the set-up steps away")
    expect(page.at_css("#list_choices").text).to include("row height and columns", "views you saved", "Only you see your views")
    expect(page.at_css("#exports").text).to include("Only you can download them", "deleted after #{Export::KEPT_FOR.in_hours.to_i} hours", "audit log permanently keeps what you asked for, with the searches and filters")
    expect(said).to include("network addresses", "account numbers, home directories and login shells (never passwords)")
    expect(page.at_css("#task_output").text).to include("keeps what the task printed", "kept permanently")
    expect(page.at_css("#alerts").text).to include("a chat, an on-call service or a mailbox", "each web address encrypted, except the server's name and port", "email address is stored as it is", "or the email address, are also in the audit log, permanently", "90 days by default")
    expect(page.at_css("#about_people").text).to include("can point to a person, perhaps you", "who a machine belongs to", "audit log keeps such a note permanently, also after it is changed", "If alerts are set up, some of it is also sent to the places named below")
    expect(said).to include("authenticator codes that were used or wrong (never the code itself)")
    expect(said).not_to include("not you.")
  end

  it "is not served on the agent hostname" do
    host! Rails.configuration.x.fleet_hosts.agent
    get "/privacy"
    expect(response).to have_http_status(:not_found)
  end
end
