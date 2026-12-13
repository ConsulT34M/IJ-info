"""로컬 개발 기본값과 분리해서 AWS용 저장소의 동작을 검증한다."""

from datetime import timedelta
from io import BytesIO
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from flask import session

from app import create_app
from app.common.storage import S3Storage, StorageError, get_storage
from app.common.timeutil import now_utc
from app.models import FaceCheck, IdDocument, Verification, db, web_sessions
from tests import conftest


def test_shared_session_on_two_app_servers(tmp_path, dev_secrets, monkeypatch):
    monkeypatch.setenv("SESSION_TYPE", "sqlalchemy")
    monkeypatch.setenv("STORAGE_BACKEND", "s3")
    monkeypatch.setenv("S3_BUCKET", "ij-test-images")
    monkeypatch.setenv("S3_KMS_KEY_ARN", "test-key")
    url = conftest.test_database_url() or f"sqlite:///{tmp_path / 'shared.db'}"

    def server(name):
        app = create_app(
            {"TESTING": True, "SQLALCHEMY_DATABASE_URI": url},
            instance_path=str(tmp_path / name),
        )

        @app.get("/counter")
        def counter():
            session["count"] = session.get("count", 0) + 1
            return str(session["count"])

        return app

    first = server("a")
    second = server("c")
    with first.app_context():
        if conftest.test_database_url():
            db.session.execute(web_sessions.delete())
            db.session.commit()
        else:
            assert not db.inspect(db.engine).has_table("web_sessions")
            web_sessions.create(db.engine)
        assert isinstance(get_storage(), S3Storage)
        assert not (tmp_path / "a" / "uploads").exists()
        assert not (tmp_path / "a" / "sessions").exists()

    # 같은 브라우저의 두 번째 요청을 다른 인스턴스가 처리한다.
    browser = first.test_client()
    assert browser.get("/counter").text == "1"
    browser.application = second
    assert browser.get("/counter").text == "2"
    with second.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(web_sessions)) == 1
        db.session.execute(web_sessions.update().values(expiry=now_utc() - timedelta(minutes=1)))
        db.session.commit()
    assert browser.get("/counter").text == "1"
    result = second.test_cli_runner().invoke(args=["session_cleanup"])
    assert result.exit_code == 0
    with second.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(web_sessions)) == 1
    with browser.session_transaction() as values:
        values.clear()
    with second.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(web_sessions)) == 0


def test_s3_round_trip_and_encryption():
    client = Mock()
    storage = S3Storage("ij-test-images", "test-key", "ap-northeast-2", client=client)
    image = conftest.sample_png()
    key = storage.save(image, "png")
    path = {"Bucket": "ij-test-images", "Key": f"auth-images/{key}"}
    client.put_object.assert_called_once_with(
        **path, Body=image, ContentType="image/png", CacheControl="no-store",
        ServerSideEncryption="aws:kms", SSEKMSKeyId="test-key", BucketKeyEnabled=True,
    )
    body = BytesIO(image)
    client.get_object.return_value = {"Body": body}
    assert storage.load(key) == image
    assert body.closed
    client.get_object.assert_called_once_with(**path)
    assert storage.delete(key)
    client.delete_object.assert_called_once_with(**path)


def test_s3_missing_image_and_failed_delete_are_distinct():
    client = Mock()
    storage = S3Storage("ij-test-images", "test-key", "ap-northeast-2", client=client)
    key = storage.new_key("jpg")
    client.head_object.side_effect = ClientError({"Error": {"Code": "404"}}, "HeadObject")
    assert storage.delete(key) is False
    client.delete_object.assert_not_called()
    client.head_object.side_effect = ClientError({"Error": {"Code": "403"}}, "HeadObject")
    with pytest.raises(StorageError):
        storage.delete(key)
    with pytest.raises(StorageError):
        storage.load("invalid.png")
    client.get_object.assert_not_called()


def test_image_delete_failure_keeps_reference_for_retry(
    flow, carrier_backend, sent_webhooks, seeded, runner, monkeypatch
):
    verification_id = flow.to_face(seeded[0])
    storage = get_storage()
    with monkeypatch.context() as patch:
        patch.setattr(storage, "delete", Mock(side_effect=StorageError("temporary")))
        assert flow.upload_face().status_code == 302

    assert db.session.get(Verification, verification_id).status == "SUCCEEDED"
    card = db.session.get(IdDocument, verification_id)
    selfie = db.session.scalars(db.select(FaceCheck)).one()
    keys = [card.s3_key, selfie.s3_key]
    assert all(storage.exists(key) for key in keys)
    assert runner.invoke(args=["purge"]).exit_code == 0
    db.session.expire_all()
    assert all(row.s3_key is None and row.deleted_at for row in (card, selfie))
    assert not any(storage.exists(key) for key in keys)
