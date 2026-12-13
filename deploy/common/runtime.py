"""systemd로 실행할 때만 쓰는 설정 준비 단계. 비밀값은 /run 아래에만 쓴다."""

import base64
import ipaddress
import json
import os
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

import boto3
from cryptography import x509
from sqlalchemy.engine import make_url

CARRIER_PREFIX = "/ij-info/asis/carrier"
CARRIER_IP = "10.30.1.10"


def check_config(data, keys):
    if not isinstance(data, dict):
        raise ValueError("JSON object required")
    for name in keys:
        if not isinstance(data.get(name), str) or not data[name].strip():
            raise ValueError(f"missing {name}")
        if name.endswith("-key") and name != "ekyc/phone/carrier-client-key":
            if len(base64.b64decode(data[name], validate=True)) != 32:
                raise ValueError(f"invalid {name}")


def write_private(path, content):
    # 새 파일을 완성한 후 교체한다. 중간에 실패하면 서비스 기동도 중단된다.
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(content, encoding="utf-8")
    temp.chmod(0o600)
    temp.replace(path)


def prepare_app(client, path):
    if os.environ["SESSION_TYPE"] != "sqlalchemy" or os.environ["STORAGE_BACKEND"] != "s3":
        raise ValueError("IJ storage settings")
    if not os.environ.get("S3_BUCKET") or not os.environ.get("S3_KMS_KEY_ARN"):
        raise ValueError("IJ S3 settings")
    if not Path(os.environ["CARRIER_CA_BUNDLE"]).is_file():
        raise FileNotFoundError("Carrier trust certificate")
    response = client.get_secret_value(SecretId=os.environ["IJ_APP_SECRET_ARN"])
    values = json.loads(response["SecretString"])
    check_config(values, (
        "ekyc/flask-secret", "ekyc/db", "ekyc/phone/carrier-client-key",
        "ekyc/rrn-key", "ekyc/mois-key", "ekyc/ci-key", "ekyc/admin-otp-key",
        "ekyc/phone/phone-hmac-key", "ekyc/phone/otp-hmac-key",
        "ekyc/phone/inbox-key", "ekyc/phone/match-token-key",
    ))
    db = make_url(values["ekyc/db"])
    if (db.drivername != "postgresql+psycopg" or not db.host or db.database != "ekyc"
            or db.query.get("sslmode") not in {"require", "verify-ca", "verify-full"}):
        raise ValueError("PostgreSQL TLS DSN")
    write_private(path, json.dumps(values))


def prepare_carrier(client, path):
    names = [f"{CARRIER_PREFIX}/{key}" for key in ("config", "tls-cert", "tls-key")]
    result = client.get_parameters(Names=names, WithDecryption=True)
    values = {p["Name"]: p["Value"] for p in result["Parameters"] if p["Type"] == "SecureString"}
    if set(values) != set(names):
        raise ValueError("incomplete Carrier SecureString settings")
    config, cert, key = (values[name] for name in names)
    data = json.loads(config)
    check_config(data, (
        "carrier/ci-key", "carrier/rrn-key", "carrier/subscriber-key",
        "ekyc/phone/carrier-client-key",
    ))
    leaf = x509.load_pem_x509_certificate(cert.encode())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if ipaddress.ip_address(CARRIER_IP) not in san.get_values_for_type(x509.IPAddress):
        raise ValueError("Carrier certificate IP SAN")
    if not leaf.not_valid_before_utc <= datetime.now(timezone.utc) < leaf.not_valid_after_utc:
        raise ValueError("Carrier certificate validity")
    cert_path, key_path = path.parent / "server.crt", path.parent / "server.key"
    write_private(cert_path, cert)
    write_private(key_path, key)
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert_path, key_path, password=b"")
    write_private(path, json.dumps(data))


def init_carrier_db():
    # carrier.seed.main()은 개발용 키를 생성하므로 데이터 적재 함수만 사용한다.
    from carrier import create_carrier_app
    from carrier.models import CarrierClient, Subscriber, db
    from carrier.seed import CARRIER_CLIENT_ID, load_people, seed_client, seed_subscribers

    with create_carrier_app().app_context():
        db.create_all()
        if db.session.scalar(db.select(Subscriber.subscriber_ref).limit(1)) is None:
            seed_subscribers(load_people(Path("seed/people.json")))
        if db.session.get(CarrierClient, CARRIER_CLIENT_ID) is None:
            seed_client()
        db.session.commit()


def main(role):
    os.umask(0o077)
    path = Path(os.environ["EKYC_SECRETS_FILE"])
    if role not in ("ij-info", "carrier") or path != Path("/run") / role / "secrets.json":
        raise ValueError("unexpected runtime path")
    if os.environ["EKYC_ENV"] != "production" or os.environ["AWS_REGION"] != "ap-northeast-2":
        raise ValueError("unexpected environment")
    if role == "ij-info":
        prepare_app(boto3.client("secretsmanager", region_name=os.environ["AWS_REGION"]), path)
    else:
        prepare_carrier(boto3.client("ssm", region_name=os.environ["AWS_REGION"]), path)
        init_carrier_db()


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as error:
        # AWS 응답, DB 주소, JSON, PEM 본문은 로그에 쓰지 않는다.
        print(f"서버 설정 준비 실패 ({type(error).__name__}). 설정과 접근 권한을 확인하세요.", file=sys.stderr)
        sys.exit(1)
