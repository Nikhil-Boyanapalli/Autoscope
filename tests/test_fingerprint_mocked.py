import autoscope.fingerprint as fp


def test_fingerprint_services_mocked(monkeypatch):
    async def fake_whatweb(url: str):
        return ["HTTPServer:nginx", "OpenSSL"]

    monkeypatch.setattr(fp, "_whatweb", fake_whatweb)
    services = {"example.com": [80, 443]}

    # Run the coroutine inline by importing asyncio
    import asyncio
    out = asyncio.run(fp.fingerprint_services(services))
    assert "example.com" in out
    assert any("nginx" in t.lower() for t in out["example.com"]) 


