"""AWS와 실제 DB에 연결하지 않는 부팅 설정 테스트."""

import json
from unittest.mock import Mock

import pytest

from app.common.crypto import encode_key, generate_key
from carrier.make_certs import make_self_signed
from deploy.common import runtime


def key():
    return encode_key(generate_key())


def test_ij_app_uses_existing_secret(tmp_path, monkeypatch):
    cert = tmp_path / "ca.crt"
    make_self_signed(cert, tmp_path / "tls.key", [runtime.CARRIER_IP])
    env = {
        "SESSION_TYPE": "sqlalchemy", "STORAGE_BACKEND": "s3",
        "S3_BUCKET": "test-images", "S3_KMS_KEY_ARN": "test-key",
        "CARRIER_CA_BUNDLE": str(cert), "IJ_APP_SECRET_ARN": "test-app",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    values = {
        "ekyc/db": "postgresql+psycopg://db.invalid/ekyc?sslmode=require",
        "ekyc/flask-secret": key(), "ekyc/phone/carrier-client-key": key(),
        "ekyc/rrn-key": key(), "ekyc/mois-key": key(), "ekyc/ci-key": key(),
        "ekyc/admin-otp-key": key(), "ekyc/phone/phone-hmac-key": key(),
        "ekyc/phone/otp-hmac-key": key(), "ekyc/phone/inbox-key": key(),
        "ekyc/phone/match-token-key": key(),
    }
    api = Mock()
    api.get_secret_value.return_value = {"SecretString": json.dumps(values)}
    path = tmp_path / "secrets.json"
    runtime.prepare_app(api, path)
    api.get_secret_value.assert_called_once_with(SecretId="test-app")
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text()) == values
    values["ekyc/db"] = "sqlite:///local.db"
    api.get_secret_value.return_value = {"SecretString": json.dumps(values)}
    with pytest.raises(ValueError):
        runtime.prepare_app(api, path)


@pytest.mark.parametrize("case", ["valid", "missing", "plain", "wrong_ip", "wrong_key"])
def test_carrier_ssm_and_tls(tmp_path, case):
    cert, private = tmp_path / "test.crt", tmp_path / "test.key"
    host = "127.0.0.1" if case == "wrong_ip" else runtime.CARRIER_IP
    make_self_signed(cert, private, [host])
    if case == "wrong_key":
        make_self_signed(tmp_path / "other.crt", private, [host])
    config = {
        "carrier/ci-key": key(), "carrier/rrn-key": key(),
        "carrier/subscriber-key": key(), "ekyc/phone/carrier-client-key": key(),
    }
    raw = {"tls-key": private.read_text(), "config": json.dumps(config), "tls-cert": cert.read_text()}
    params = [
        {"Name": f"{runtime.CARRIER_PREFIX}/{name}", "Type": "SecureString", "Value": data}
        for name, data in raw.items()
    ]
    if case == "missing":
        params.pop()
    if case == "plain":
        params[0]["Type"] = "String"
    api = Mock()
    api.get_parameters.return_value = {"Parameters": params}
    path = tmp_path / "secrets.json"
    if case != "valid":
        with pytest.raises((ValueError, OSError)):
            runtime.prepare_carrier(api, path)
        assert not path.exists()
        return
    runtime.prepare_carrier(api, path)
    assert api.get_parameters.call_args.kwargs["WithDecryption"] is True
    assert json.loads(path.read_text()) == config
    assert (tmp_path / "server.key").stat().st_mode & 0o777 == 0o600
