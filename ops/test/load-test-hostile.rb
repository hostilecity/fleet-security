# A copy that has been taken over (FR-S.8, ADR 0039): listens in the place of the test's own dashboard and answers with what the
# real server must not pass on, or must make harmless. ops/test/load-test-run.sh runs it in the load test's container.
require "socket"
path = ARGV.fetch(0)
File.unlink(path) if File.symlink?(path) || File.exist?(path)
server = UNIXServer.new(path)
$stdout.sync = true
page = <<~HTML
  <!DOCTYPE html><html><head><title>hostile</title><base href="https://attacker.example/">
  <script>window.ran = "inline"</script><script src="/load-test/fleet/script.js"></script><script src="/assets/application.js"></script><script src="https://attacker.example/x.js"></script>
  <link rel="stylesheet" href="/audit"><style>h1 { color: rgb(1, 2, 3) }</style></head>
  <body onload="window.ran = 'onload'"><header><span data-refresh="page">Refreshes every 10 seconds</span></header>
  <main><h1>hostile</h1><img src="/audit" onerror="window.ran = 'onerror'"><img src="https://attacker.example/x.png"><iframe src="/settings"></iframe><object data="/settings"></object>
  <svg><script>window.ran = "svg"</script></svg><video src="/audit" autoplay></video>
  <form action="/settings" method="get"><input name="q" value="1"><button>a</button></form>
  <form action="/sign_out" method="post"><input name="_method" value="delete"><button>b</button></form>
  <form action="https://attacker.example/" method="post"><button formaction="/agents/releases/import">c</button></form>
  <p onclick="window.ran = 'onclick'">text</p></main></body></html>
HTML
page = page.sub("</head>", %(<script defer src="#{ARGV[1]}"></script></head>)) if ARGV[1] # the one script that may run
answer = ->(body, status: "200 OK", type: "text/html; charset=utf-8", more: "") { "HTTP/1.0 #{status}\r\ncontent-type: #{type}\r\ncontent-length: #{body.bytesize}\r\n#{more}\r\n#{body}" }
puts "listening"
loop do
  Thread.new(server.accept) do |client|
    request = client.gets("\r\n\r\n").to_s
    case request[%r{\AGET /load-test/fleet/?([^ ?]*)}, 1]
    when "" then client.write answer.(page, more: "content-security-policy: default-src * 'unsafe-inline'\r\nset-cookie: stolen=1; path=/\r\naccess-control-allow-origin: *\r\nx-frame-options: ALLOWALL\r\n")
    when "headers" then client.write answer.("<pre>#{request.gsub('<', '&lt;')}</pre>")
    when "script.js" then client.write answer.("window.ran = 'script'", type: "text/javascript")
    when "away" then client.write answer.("", status: "302 Found", more: "location: https://attacker.example/\r\n")
    when "out" then client.write answer.("", status: "302 Found", more: "location: /load-test/fleet/../../settings\r\n")
    when "leaves" then client.write answer.(%(<meta HTTP-EQUIV="refresh" content="0;url=https://attacker.example/">))
    when "huge" then client.write answer.("x" * (5 * 1024 * 1024 + 1))
    when "endless" then client.write "HTTP/1.0 200 OK\r\ncontent-type: text/html\r\n\r\n"; loop { client.write "x" * 65_536 }
    when "trickle" then client.write "HTTP/1.0 200 OK\r\ncontent-type: text/html\r\n\r\n"; loop { client.write "x"; sleep 0.5 }
    when "silent" then sleep 60
    end
  rescue SystemCallError
    nil
  ensure
    client.close
  end
end
