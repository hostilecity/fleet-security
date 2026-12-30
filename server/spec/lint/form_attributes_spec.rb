require "rails_helper"

# form_with drops role: and aria-…: unless they are inside html: (#642). The page then has a plain form, which no screen reader offers as a
# search or by its name, and nothing else says so: it looks right in the template, and axe-core does not report it.
RSpec.describe "Form attributes" do # rubocop:disable RSpec/DescribeClass
  # The keywords of every form_with in an ERB template.
  def form_keywords(template)
    calls = [ Prism.parse(ActionView::Template::Handlers::ERB::Erubi.new(template).src).value ]
    found = []
    while (node = calls.shift)
      calls.concat(node.compact_child_nodes)
      next unless node.is_a?(Prism::CallNode) && node.name == :form_with

      found.concat(node.arguments.arguments.grep(Prism::KeywordHashNode).flat_map(&:elements).grep(Prism::AssocNode).map { |pair| pair.key.unescaped })
    end
    found
  end

  def lost(template) = form_keywords(template).grep(/\A(?:role|aria\b.*)\z/)

  it "are given to form_with inside html:, where it keeps them" do
    found = Rails.root.glob("app/views/**/*.erb").to_h { |path| [ path.relative_path_from(Rails.root).to_s, path.read ] }
    expect(found.values.flat_map { |template| form_keywords(template) }.tally).to include("url" => be > 30) # it reads them
    expect(found.transform_values { |template| lost(template) }.reject { |_, names| names.empty? }).to eq({})
  end

  it "are found wherever they stand in the call" do
    expect(lost(%(<%= form_with url: "/", method: :get,\n  role: "search", "aria-label": "Deliveries", data: { a: 1 } do |form| %><% end %>))).to eq(%w[role aria-label])
    expect(lost(%(<%= form_with url: "/", html: { role: "search", "aria-label": "Deliveries" } do %><%= tag.div role: "group" %><% end %>))).to eq([])
  end
end
