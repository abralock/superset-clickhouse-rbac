import pytest

from dd_sync.config import settings_from_conn_values as f


def mk(**kw):
    a = dict(dd_host="http://dd:8080", dd_schema=None, dd_port=None, dd_login="u", dd_password="p",
             dd_extra={}, ch_host="http://ch:8123", ch_schema=None, ch_port=None,
             ch_login="c", ch_password="cp", ch_extra={}, public_url=None)
    a.update(kw)
    return f(**a)


def test_user_password_and_defaults():
    s = mk()
    assert (s.dd_api_url, s.dd_user, s.dd_password, s.dd_token) == ("http://dd:8080", "u", "p", None)
    assert (s.ch_url, s.ch_user, s.ch_password) == ("http://ch:8123", "c", "cp")
    assert s.dd_public_url == "http://dd:8080" and s.dd_verify is True and s.ch_verify is True


def test_empty_login_means_token():
    s = mk(dd_login="", dd_password="tok")
    assert s.dd_token == "tok" and s.dd_user is None and s.dd_password is None


def test_scheme_from_schema_then_https_and_port():
    assert mk(dd_host="dd.corp", dd_schema="http").dd_api_url == "http://dd.corp"
    assert mk(dd_host="dd.corp").dd_api_url == "https://dd.corp"
    assert mk(dd_host="dd.corp", dd_port=8443).dd_api_url == "https://dd.corp:8443"
    assert mk(dd_host="http://dd:8080/", dd_port=9).dd_api_url == "http://dd:8080"


def test_verify_and_public_url():
    s = mk(dd_extra={"verify": False}, ch_extra={"verify": "/ca.pem"}, public_url="https://dojo.corp")
    assert s.dd_verify is False and s.ch_verify == "/ca.pem" and s.dd_public_url == "https://dojo.corp"


def test_errors():
    with pytest.raises(ValueError):
        mk(dd_host="")
    with pytest.raises(ValueError):
        mk(dd_login="", dd_password="")


def test_verify_string_false():
    assert mk(dd_extra={"verify": "false"}, ch_extra={"verify": "FALSE"}).dd_verify is False
    assert mk(ch_extra={"verify": "false"}).ch_verify is False


def test_schemeless_host_trailing_slash():
    assert mk(dd_host="dd.corp/", dd_schema="http").dd_api_url == "http://dd.corp"
    assert mk(dd_host="dd.corp/", dd_port=8443).dd_api_url == "https://dd.corp:8443"


def test_public_url_whitespace_stripped_and_blank_defaults():
    assert mk(public_url="  https://dojo.corp \n").dd_public_url == "https://dojo.corp"
    assert mk(public_url="   ").dd_public_url == "http://dd:8080"


def test_guard_ratio_from_extra():
    assert mk().guard_ratio == 0.8
    assert mk(dd_extra={"guard_ratio": 0.5}).guard_ratio == 0.5
    assert mk(dd_extra={"guard_ratio": "1"}).guard_ratio == 1.0


@pytest.mark.parametrize("ratio", [0, -1, 1.5, "0", "x", float("nan"), True])
def test_guard_ratio_from_extra_rejected(ratio):
    with pytest.raises(ValueError, match="guard_ratio"):
        mk(dd_extra={"guard_ratio": ratio})
