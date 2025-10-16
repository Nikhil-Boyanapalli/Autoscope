from pathlib import Path
from autoscope.report import write_csv_report


def test_write_csv_report(tmp_path: Path):
    payload = {
        "targets": [
            {
                "identifier": "api.example.com",
                "type": "hostname",
                "resolved_ips": ["1.2.3.4"],
                "live": True,
                "services": [{"port": 443, "proto": "tcp"}],
            }
        ]
    }
    out = write_csv_report(tmp_path, payload)
    assert out.exists()
    text = out.read_text()
    assert "api.example.com" in text
    assert "443" in text


