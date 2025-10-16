from pathlib import Path
from autoscope.io import read_scope_file


def test_read_scope_file(tmp_path: Path):
    content = """
    # comment
    example.com

    *.example.com
    10.0.0.0/24
    """
    f = tmp_path / "scope.txt"
    f.write_text(content)
    items = read_scope_file(f)
    assert items == ["example.com", "*.example.com", "10.0.0.0/24"]


