# weak_signing_keys lab: Rack 2.2's own cookie session store, one small site per port, behind nginx/wk.conf.
#   9101 wk-rack      secret "change_me", the example of Rack's Rack::Session::Cookie documentation (positive)
#   9102 wk-racksafe  a random 64-byte secret made at start (negative)
require "rack"
require "webrick"
require "securerandom"

def site(secret)
  page = lambda do |env|
    env["rack.session"]["visits"] = env["rack.session"]["visits"].to_i + 1
    [200, { "Content-Type" => "text/html; charset=utf-8" },
     ["<!doctype html><html lang=\"en\"><head><title>Lab</title></head><body><h1>Lab</h1></body></html>"]]
  end
  Rack::Session::Cookie.new(page, key: "rack.session", path: "/", secret: secret,
                                  secure: true, httponly: true, same_site: :lax)
end

[[9101, "change_me"], [9102, SecureRandom.hex(64)]].map do |port, secret|
  Thread.new do
    Rack::Handler::WEBrick.run(site(secret), Host: "0.0.0.0", Port: port,
                               AccessLog: [], Logger: WEBrick::Log.new(File::NULL))
  end
end.each(&:join)
