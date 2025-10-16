from pathlib import Path
import autoscope.cli as cli


def test_pipeline_mocked(tmp_path, monkeypatch):
    # Mock discovery/resolve/liveness/scan/ownership to avoid network/tools
    monkeypatch.setattr("autoscope.discover.discover", lambda inputs, rate_limit=None: inputs)
    monkeypatch.setattr("autoscope.resolve.resolve_hostnames", lambda hosts: {h: ["1.2.3.4"] for h in hosts})
    monkeypatch.setattr("autoscope.liveness.check_liveness", lambda hosts, concurrency=20, timeout=3.0: {h: True for h in hosts})
    monkeypatch.setattr("autoscope.scan.scan_targets", lambda hosts, mode="default", audit=None: {h: [443] for h in hosts})
    monkeypatch.setattr("autoscope.ownership.classify_ownership", lambda ids, rate_limit=None: {i: {"asn": "TEST"} for i in ids})

    scope = tmp_path / "scope.txt"
    scope.write_text("example.com\n")
    out_dir = tmp_path / "out"

    rc = cli.main(["-i", str(scope), "-o", str(out_dir), "--assume-consent", "--report-format", "json,md,csv"]) 
    assert rc == 0

    # Check output files
    assert (out_dir / "autoscope.json").exists()
    assert (out_dir / "autoscope.md").exists()
    assert (out_dir / "autoscope.csv").exists()


