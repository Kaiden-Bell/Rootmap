import hashlib

import pytest
from pydantic import ValidationError

from src.models.models import (
    ClientIdentity,
    ScriptResponse,
    SystemReport,
)

# The parts of the client's collector.py output that matter here.
COLLECTOR_OUTPUT = {
    "host": {
        "hostname": "hatchery",
        "os": "Ubuntu",
        "os_version": "22.04",
        "ip_addresses": [
            {"interface": "docker0", "ip": "172.17.0.1", "prefix": 16, "virtual": True},
            {"interface": "eth0", "ip": "10.0.0.5", "prefix": 24, "virtual": False},
        ],
    },
    "listening": [],
    "errors": [],
}


def with_address(**override):
    address = {"interface": "eth0", "ip": "10.0.0.5", "prefix": 24} | override
    return {"host": {"hostname": "h", "ip_addresses": [address]}}


def test_accepts_collector_output():
    r = SystemReport.model_validate(COLLECTOR_OUTPUT)
    assert r.host.hostname == "hatchery"
    assert r.host.os == "Ubuntu"
    assert r.host.os_version == "22.04"


def test_prefix_comes_from_the_matching_address():
    host = SystemReport.model_validate(COLLECTOR_OUTPUT).host
    assert host.prefix_for("10.0.0.5") == 24
    assert host.prefix_for("10.9.9.9") is None


def test_values_the_collector_could_not_read_are_accepted():
    r = SystemReport.model_validate(
        {"host": {"hostname": None, "os": None, "os_version": None, "ip_addresses": []}}
    )
    assert r.host.os is None


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"host": None},
        {"Operating System": "Ubuntu", "Hostname": "old-format"},
        with_address(ip="999.1.1.1"),
        with_address(prefix=33),
        with_address(prefix=-1),
        {"host": {"os": "x" * 256}},
    ],
)
def test_invalid_reports_rejected(body):
    with pytest.raises(ValidationError):
        SystemReport.model_validate(body)


def test_script_response_sha256_matches_content():
    content = "print('hi')\n"
    s = ScriptResponse(script_id="system_collector", content=content)
    expected = hashlib.sha256(content.encode()).hexdigest()
    assert s.sha256 == expected
    assert s.model_dump()["sha256"] == expected  # included in the response body


def test_client_identity_is_immutable_and_defaults_deny():
    c = ClientIdentity(client_id="c1", host_id=1)
    assert c.allowed_scripts == frozenset()
    assert c.can_read_reports is False
    with pytest.raises(ValidationError):
        c.client_id = "other"
