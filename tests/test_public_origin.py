import pytest

from demo_app.app.public_origin import public_origin


def test_render_uses_its_https_domain_without_localhost_defaults():
    origin, rp = public_origin({"RENDER": "true", "RENDER_EXTERNAL_URL":
                               "https://sessionlock-enterprise.onrender.com"})
    assert origin == "https://sessionlock-enterprise.onrender.com"
    assert rp == "sessionlock-enterprise.onrender.com"


@pytest.mark.parametrize("extra", [
    {"WEBAUTHN_ORIGIN": "http://localhost:8001"},
    {"WEBAUTHN_RP_ID": "localhost"},
    {"SESSIONLOCK_PUBLIC_ORIGIN": "https://example.com/path"},
])
def test_hosted_mismatches_fail_before_serving_a_broken_login(extra):
    with pytest.raises(ValueError):
        public_origin({"RENDER": "true", "RENDER_EXTERNAL_URL": "https://console.example.com", **extra})


def test_local_and_custom_domains_are_explicit():
    assert public_origin({}) == ("http://localhost:8001", "localhost")
    assert public_origin({"SESSIONLOCK_PUBLIC_ORIGIN": "https://console.example.com/"}) == (
        "https://console.example.com", "console.example.com")
