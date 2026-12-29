require "rails_helper"

# What the real server takes over from a page of a test's copy (FR-S.8, docs/backlog/specs/lt-sim-dash.md), hostile ones included.
RSpec.describe LoadTest::Markup do
  def content(html) = described_class.of("<html><body><main>#{html}</main></body></html>")&.first

  it "takes the main part only, and its first heading" do
    page = "<title>t</title><header>h</header><main id=m><h1 class=big>Fleet\n of <blink>two</blink></h1><p>text</p></main><footer>f</footer>"
    expect(described_class.of(page)).to eq([ "<h1 class=\"big\">Fleet\n of </h1><p>text</p>", "Fleet of two" ])
    expect(described_class.of("<p>no main part</p>")).to be_nil
    expect(described_class.of("<main>#{'x' * 300}</main>").last).to eq("")
  end

  it "takes no page that is larger, deeper or has more attributes than one of the app's" do
    fits = ->(html) { described_class.of("<main>#{html}</main>") && true }
    too_much = raise_error(described_class::TooMuch)
    limit = described_class::MAX_ELEMENTS - 4 # html, head, body and main
    expect(fits.("<br>" * limit)).to be(true)
    expect { fits.("<br>" * (limit + 1)) }.to too_much
    expect { fits.("<table>#{'<p>x<tr>' * 20_000}") }.to too_much
    expect(fits.("<div>" * 90)).to be(true)
    expect { fits.("<div>" * 101) }.to too_much
    attributes = ->(count) { "<p #{(1..count).map { |i| "a#{i}" }.join(' ')}>x</p>" }
    expect(fits.(attributes.(50))).to be(true)
    expect { fits.(attributes.(51)) }.to too_much
  end

  it "does not even parse a page with far too many" do
    allow(Nokogiri::HTML5::Document).to receive(:parse)
    expect { described_class.of("<main>#{'<b>x</b>' * 30_001}</main>") }.to raise_error(described_class::TooMuch)
    expect(Nokogiri::HTML5::Document).not_to have_received(:parse)
  end

  it "takes an attribute only with a value that it may have" do
    {
      '<p id="a b">x</p><p id="a&quot;b">x</p><p role="dialog">x</p><p class="a;b">x</p><p tabindex="5">x</p><p hidden="until-found">x</p><p aria-labelledby="a/b">x</p>' => "<p>x</p>" * 7,
      '<p id="a-b" role="status" class="a b" tabindex="0" hidden>x</p>' => '<p id="a-b" role="status" class="a b" tabindex="0" hidden="">x</p>',
      '<table><tbody><tr><td colspan="9999" rowspan="x">x</td><td colspan="2">x</td></tr></tbody></table>' => '<table><tbody><tr><td>x</td><td colspan="2">x</td></tr></tbody></table>',
      '<meter value="url(x)" max="8">x</meter><time datetime="&lt;">x</time>' => '<meter max="8">x</meter><time>x</time>',
      '<svg viewBox="0 0 1 1; x" preserveAspectRatio="xMidYMid"><rect x="calc(1px)" y="2"></rect></svg>' => '<svg><rect y="2"></rect></svg>'
    }.each { |html, left| expect(content(html)).to eq(left) }
  end

  it "leaves a page's own elements as they are" do
    [ '<div class="strip" aria-label="Fleet status"><a href="/load-test/fleet/?status=online"><span class="count">5</span></a></div>', '<p>a<br>b &lt;script&gt; &amp;amp; "q"</p>'.gsub('"q"', "&quot;q&quot;"),
      '<table class="hosts"><caption class="visually-hidden">Hosts</caption><tbody><tr id="row_host_1"><th scope="row">a</th><td colspan="2" data-label="Status">b</td></tr></tbody></table>',
      '<form class="filters" action="/load-test/fleet/" method="get"><label>Search<input type="search" name="q" id="q" value="a" maxlength="100"></label><select name="status"><option selected="selected" value="">All</option></select><button class="btn">Apply</button></form>',
      '<details open="" id="d"><summary>More</summary><a href="#top">Top</a> <a href="?page=2">Next</a></details>', '<meter min="0" max="8" value="3.5">3</meter><time datetime="2026-12-28">today</time>',
      '<div aria-hidden="true"><a href="/load-test/fleet/hosts/1" tabindex="-1">said elsewhere</a></div>',
      '<svg viewBox="0 0 10 5" preserveAspectRatio="none" role="img" aria-labelledby="t"><title id="t">Open &lt;b&gt;</title><rect class="a" x="0" y="0" width="4.5" height="5"></rect><polyline points="0,1 2,3.5"></polyline><text x="4" y="8">Dec</text></svg>',
      '<a href="/load-test/fleet/hosts/1"><svg class="icon" viewBox="0 0 20 20" aria-hidden="true"><path d="M10 17v-5.5M10 11.5 4.75 7.25z"></path><g class="solid"><circle cx="6" cy="6.25" r="1.1"></circle><ellipse cx="10" cy="5" rx="6.25" ry="2.25"></ellipse></g></svg>Host</a>'
    ].each { |html| expect(content(html)).to eq(html) }
  end

  it "lets nothing through that could load, run, look up a name or pass for a sign-in" do
    {
      '<link rel="prerender" href="/settings"><link rel=preconnect href="https://attacker.example"><link rel=dns-prefetch href="//attacker.example">' => "",
      '<meta http-equiv="refresh" content="0;url=https://attacker.example"><base href="https://attacker.example/"><style>*{}</style><title>x</title>' => "",
      '<script>x()</script><script src="/assets/application.js"></script><script type="speculationrules">{}</script><noscript>a</noscript><template><b>x</b></template>' => "",
      '<iframe src="/settings" srcdoc="x"></iframe><frame src=x><object data="/settings">x</object><embed src="/x"><portal src="/x"></portal><img src="https://attacker.example/x.png" srcset="x 1x" onerror="x()">' => "",
      '<video src=/x poster=/y></video><audio src=/x></audio><picture><source srcset="/x"></picture><math><mi href="/x">x</mi></math><marquee>x</marquee><dialog open>x</dialog>' => "",
      '<p onclick="x()" onfocus="x()" style="background:url(https://attacker.example)" autofocus contenteditable is="x-y" nonce="n" data-refresh="page" data-controller="x">text</p>' => "<p>text</p>",
      '<a href="https://attacker.example/">out</a> <a href="//attacker.example">b</a> <a href="/settings">c</a> <a href="javascript:x()">d</a> <a href="/load-test/fleet/../../settings">e</a> <a href="/load-test/fleets">f</a>' => "out b c d e f",
      '<a href="/load-test/fleet/hosts/1" ping="https://attacker.example" target="_blank" download="x" rel="opener" attributionsrc="/x">host</a>' => '<a href="/load-test/fleet/hosts/1">host</a>',
      '<form action="/load-test/fleet/x"><h2>Sign in</h2><input type="password" name="password"><input name="code" autocomplete="one-time-code"><button>Sign in</button></form>' => "",
      '<form action="/load-test/fleet/x"><input type="text" name="q"><input type="hidden" name="q"><button>Go</button></form>' => "",
      '<form action="/sign_out" method="post"><input type="search" name="q"></form><form action="https://attacker.example/"><input type="search" name="q"></form><form action="/load-test/fleet/" method="post"><select name="tag"></select></form>' => "",
      '<form action="/load-test/fleet/" name="querySelector" target="x" enctype="x"><input type="search" name="q" autocomplete="one-time-code"><input type="password" name="q"><button formaction="/settings" name="x" value="y">Go</button></form>' =>
        '<form action="/load-test/fleet/" method="get"><input type="search" name="q"><button>Go</button></form>',
      '<textarea name="q">x</textarea><input type="file" name="q"><input type="image" src="/x" name="q">' => "",
      '<svg><script>x()</script><style>x</style><image href="/x"/><use href="/x#y"/><a href="/x"><text>t</text></a><foreignObject><p>html</p></foreignObject><rect fill="url(/x)" onload="x()" x="1"/><title><b>words</b></title></svg>' =>
        '<svg><rect x="1"></rect><title></title></svg>',
      '<svg><path d="M0 0;url(/x)" fill="url(/x)"/><g onclick="x()" mask="url(/x)"><a href="/settings"><path d="M1 1"/></a><script>x()</script><path d="M2 2" style="x"/></g></svg>' =>
        '<svg><path></path><g><path d="M2 2"></path></g></svg>',
      "<!-- comment --><p>a</p>" => "<p>a</p>",
      '<p title="&quot;&gt;&lt;script&gt;x()&lt;/script&gt;">&lt;img src=x onerror=x()&gt;</p>' => '<p title="&quot;&gt;&lt;script&gt;x()&lt;/script&gt;">&lt;img src=x onerror=x()&gt;</p>'
    }.each { |hostile, left| expect(content(hostile)).to eq(left), "#{hostile}\ngave #{content(hostile)}" }
  end

  it "has every element that the app's pages write, but what only changes things or needs a script" do
    written = Rails.root.glob("app/views/**/*.erb").reject { |file| file.to_s.match?(%r{/(layouts|pwa)/}) }.flat_map { |file| file.read.scan(/<([a-z][a-z0-9]*)[ >]/) }.flatten.uniq
    expect(written - described_class::ELEMENTS.keys - described_class::DRAWING.keys).to match_array(%w[datalist dialog noscript]) # all in forms that change something
    expect(content('<turbo-frame id="evaluation_progress"><p>3 of 9</p></turbo-frame>')).to eq("<p>3 of 9</p>")
  end

  it "lists only what does no harm" do
    names = described_class::ELEMENTS.keys + described_class::DRAWING.keys
    expect(names & %w[script style link meta base iframe frame object embed img picture source video audio portal template noscript textarea dialog foreignObject use image a4 math]).to eq([])
    attributes = [ *described_class::COMMON.keys, *(described_class::ELEMENTS.values + described_class::DRAWING.values).flat_map(&:keys) ].uniq
    expect(attributes.grep(/\Aon|src|style|formaction|ping|target|srcdoc|autocomplete|xlink|\Aname\z.*code/)).to eq([])
    expect(described_class::ELEMENTS.select { |_, rules| rules.value?(:link) }.keys).to eq(%w[a form])
    expect(described_class::FIELDS.grep(/pass|code|otp|token|secret/)).to eq([])
  end
end
