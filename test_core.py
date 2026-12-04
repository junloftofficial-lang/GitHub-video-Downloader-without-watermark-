# Run: python test_core.py   (no extra packages needed)
import time
import core

assert core.validate_url("https://www.tiktok.com/@u/video/123")
assert core.validate_url("https://vm.tiktok.com/ZMabc/")
for bad in ["http://tiktok.com/@u/video/1", "https://evil.com/@u", "https://tiktok.com.evil.com/x",
            "https://user:p@tiktok.com/x", "https://tiktok.com:444/x", "https://tiktok.com/", None, "x" * 400]:
    assert core.validate_url(bad) is None, bad

tok = core.sign_url("s3cret", "https://cdn.example.com/a.mp4")
assert core.verify_token("s3cret", tok) == "https://cdn.example.com/a.mp4"
assert core.verify_token("other", tok) is None
assert core.verify_token("s3cret", tok + "x") is None
assert core.verify_token("s3cret", core.sign_url("s3cret", "https://a/b", ttl=-5)) is None
assert core.verify_token("s3cret", core.sign_url("s3cret", "http://a/b")) is None
assert core.verify_token("s3cret", "garbage") is None

assert not core.is_public_https("http://example.com/x")
assert not core.is_public_https("https://127.0.0.1/x")
assert not core.is_public_https("https://localhost/x")
assert not core.is_public_https("https://169.254.169.254/latest")

ok = {"code": 0, "msg": "success", "data": {"title": "T", "cover": "https://c/x.jpg",
      "play": "https://c/sd.mp4", "wmplay": "https://c/wm.mp4", "hdplay": "/video/hd.mp4"}}
r = core.normalize_tikwm(ok)
assert [f["label"] for f in r["formats"]] == ["HD", "SD"], r
assert r["formats"][0]["url"] == "https://www.tikwm.com/video/hd.mp4"
assert all("wm.mp4" not in f["url"] for f in r["formats"])
for bad, why in [({"code": -1, "msg": "Url parsing is failed"}, None),
                 ({"code": 0, "data": {"images": ["a"], "play": "https://x"}}, "photo"),
                 ({"code": 0, "data": {"play": "http://insecure"}}, None)]:
    try:
        core.normalize_tikwm(bad); raise SystemExit("should fail")
    except core.NoFiles as e:
        assert why is None or str(e) == why

g = core.normalize_generic({"title": "a", "thumbnail": "https://t", "formats": [{"height": 720, "url": "https://a"}, {"height": 360, "url": "https://b"}, {"height": 1, "url": "http://c"}]})
assert [f["height"] for f in g["formats"]] == [360, 720]

rl = core.RateLimiter(3, 60)
assert [rl.allow("ip", now=1000 + i) for i in range(5)] == [True, True, True, False, False]
assert rl.allow("ip", now=1100)
print("all core tests passed")

long = "https://www.tiktok.com/@poviolinist/video/7707976751628045590?_r=1&u_code=abc&" + "x=1&" * 200
assert core.validate_url(long) == "https://www.tiktok.com/@poviolinist/video/7707976751628045590"
print("long share link ok")

# --- yt-dlp normalizer + header-carrying tokens ---
info = {"title": "t", "thumbnail": "https://x/c.jpg", "formats": [
    {"format_id": "download", "format_note": "Download video, watermarked", "url": "https://wm/1", "height": 1080, "vcodec": "h264"},
    {"format_id": "h264_540p", "url": "https://cdn/540", "height": 540, "vcodec": "h264", "http_headers": {"Referer": "https://www.tiktok.com/", "X-Evil": "1"}},
    {"format_id": "bytevc1_720p", "url": "https://cdn/720", "height": 720, "vcodec": "hevc"},
    {"format_id": "aud", "url": "https://cdn/a", "vcodec": "none"},
    {"format_id": "http", "url": "http://insecure/x", "height": 1080, "vcodec": "h264"},
]}
r = core.normalize_ytdlp(info, lambda u: "tt=1")
assert [f["url"] for f in r["formats"]] == ["https://cdn/720", "https://cdn/540"], r
assert r["formats"][1]["headers"] == {"Referer": "https://www.tiktok.com/", "Cookie": "tt=1"}
try:
    core.normalize_ytdlp({"formats": [{"format_id": "download", "url": "https://wm/1"}]})
    raise SystemExit("watermarked-only must fail")
except core.NoFiles:
    pass
tok = core.sign_url("s", "https://cdn/540", headers={"Cookie": "a=b", "X-Evil": "1", "Referer": "x\ny"})
assert core.verify_token_ex("s", tok) == ("https://cdn/540", {"Cookie": "a=b"})
assert core.verify_token("s", tok) == "https://cdn/540"
print("ytdlp normalizer + signed headers ok")
