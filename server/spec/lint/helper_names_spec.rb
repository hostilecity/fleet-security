require "rails_helper"

# Rails includes every helper in every view, so of two methods with one name only the last loaded is ever called, whichever page
# asks. Two branches can each add one without a conflict.
RSpec.describe "Helper names" do # rubocop:disable RSpec/DescribeClass
  it "defines each helper once" do
    names = Rails.root.glob("app/helpers/**/*.rb").flat_map { |path| path.read.scan(/^\s*def ([a-z_]\w*[?!]?)/).flatten.map { |name| [ name, path.basename.to_s ] } }
    twice = names.group_by(&:first).transform_values { |found| found.map(&:last) }.select { |_, files| files.many? }
    expect(twice).to eq({})
  end
end
