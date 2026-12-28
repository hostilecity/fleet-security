require "rails_helper"

# What a stored entry says (KEV-DETAILS #557).
RSpec.describe KevEntry do
  it "gives ransomware use as true or not known, never as no" do
    expect([ true, false ].map { |known| described_class.new(known_ransomware: known).ransomware }).to eq([ true, nil ])
  end
end
