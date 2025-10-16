from autoscope.exclude import parse_excludes, is_excluded


def test_domain_exclude_subdomain():
    excludes = parse_excludes("example.com")
    assert is_excluded("api.example.com", excludes)
    assert not is_excluded("other.com", excludes)


def test_cidr_exclude_ip():
    excludes = parse_excludes("10.0.0.0/24")
    assert is_excluded("10.0.0.42", excludes)
    assert not is_excluded("10.0.1.1", excludes)


