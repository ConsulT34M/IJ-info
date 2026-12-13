"""이미지 저장소. 로컬 구현과 S3 구현을 바꿔 끼울 수 있게 인터페이스로 둔다.

- 로컬과 S3 모두 DB에는 UUID 파일명만 저장한다. 버킷 경로는 저장소에서 붙인다.
- 키에는 경로 구분자를 넣지 않고, 형식을 검사해 경로 조작을 막는다.
"""

from __future__ import annotations

import re
import uuid
from abc import ABC, abstractmethod
from contextlib import closing, contextmanager
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError
from flask import current_app

KEY_PATTERN = re.compile(r"^[0-9a-f]{32}\.(jpg|jpeg|png)$")


class StorageError(RuntimeError):
    """저장소 오류."""


class Storage(ABC):
    """이미지 저장소 인터페이스."""

    @abstractmethod
    def save(self, data: bytes, extension: str) -> str:
        """저장하고 키를 돌려준다."""

    @abstractmethod
    def load(self, key: str) -> bytes:
        """키로 읽는다. 없으면 StorageError."""

    @abstractmethod
    def delete(self, key: str) -> bool:
        """지운다. 이미 없으면 False."""

    @abstractmethod
    def exists(self, key: str) -> bool:
        """있는지 본다."""

    @staticmethod
    def new_key(extension: str) -> str:
        """UUID 파일명. 원본 파일명은 쓰지 않는다."""
        ext = extension.lower().lstrip(".")
        key = f"{uuid.uuid4().hex}.{ext}"
        if not KEY_PATTERN.fullmatch(key):
            raise StorageError(f"허용되지 않은 확장자다: {extension}")
        return key

    @staticmethod
    def check_key(key: str) -> str:
        """경로 조작을 막기 위해 키 형식을 검사한다."""
        if not isinstance(key, str) or not KEY_PATTERN.fullmatch(key):
            raise StorageError("저장소 키 형식이 올바르지 않다")
        return key


class LocalStorage(Storage):
    """로컬 파일 저장소(개발·실습용)."""

    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)

    def _path(self, key: str) -> Path:
        return self.base_dir / self.check_key(key)

    def save(self, data: bytes, extension: str) -> str:
        key = self.new_key(extension)
        self.base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.base_dir / key
        path.write_bytes(data)
        path.chmod(0o600)
        return key

    def load(self, key: str) -> bytes:
        path = self._path(key)
        if not path.exists():
            raise StorageError("저장소에 파일이 없다")
        return path.read_bytes()

    def delete(self, key: str) -> bool:
        path = self._path(key)
        if not path.exists():
            return False
        path.unlink()
        return True

    def exists(self, key: str) -> bool:
        return self._path(key).exists()


@contextmanager
def _s3_errors():
    """호출부에는 객체 경로와 AWS 응답을 포함하지 않는 오류만 전달한다."""
    try:
        yield
    except (ClientError, BotoCoreError, OSError) as exc:
        raise StorageError("인증 이미지 저장소 요청에 실패했습니다.") from exc


class S3Storage(Storage):
    """인증 이미지 전용 비공개 버킷. 인증 종결 시 앱에서 직접 삭제한다."""

    def __init__(self, bucket: str, kms_key_arn: str, region: str, *, client=None):
        if not bucket or not kms_key_arn or not region:
            raise ValueError("S3 저장에는 S3_BUCKET, S3_KMS_KEY_ARN, AWS_REGION이 필요합니다.")
        self.bucket = bucket
        self.kms_key_arn = kms_key_arn
        self.region = region
        self._client = client

    @property
    def client(self):
        if self._client is None:
            import boto3

            self._client = boto3.client("s3", region_name=self.region)
        return self._client

    def _object_key(self, key: str) -> str:
        return "auth-images/" + self.check_key(key)

    def save(self, data: bytes, extension: str) -> str:
        key = self.new_key(extension)
        with _s3_errors():
            self.client.put_object(
                Bucket=self.bucket,
                Key=self._object_key(key),
                Body=data,
                ContentType="image/png" if key.endswith(".png") else "image/jpeg",
                CacheControl="no-store",
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=self.kms_key_arn,
                BucketKeyEnabled=True,
            )
        return key

    def load(self, key: str) -> bytes:
        path = self._object_key(key)
        with _s3_errors():
            response = self.client.get_object(Bucket=self.bucket, Key=path)
            with closing(response["Body"]) as body:
                return body.read()

    def delete(self, key: str) -> bool:
        if not self.exists(key):
            return False
        with _s3_errors():
            self.client.delete_object(Bucket=self.bucket, Key=self._object_key(key))
        return True

    def exists(self, key: str) -> bool:
        path = self._object_key(key)
        with _s3_errors():
            try:
                self.client.head_object(Bucket=self.bucket, Key=path)
            except ClientError as exc:
                if exc.response["Error"]["Code"] in {"404", "NoSuchKey", "NotFound"}:
                    return False
                raise
        return True


def build_storage(config) -> Storage:
    """설정에 맞는 저장소를 만든다."""
    backend = str(config.get("STORAGE_BACKEND", "local")).lower()
    if backend == "s3":
        return S3Storage(
            config.get("S3_BUCKET", ""),
            config.get("S3_KMS_KEY_ARN", ""),
            config.get("AWS_REGION", "ap-northeast-2"),
        )
    if backend == "local":
        return LocalStorage(config["UPLOAD_DIR"])
    raise ValueError("STORAGE_BACKEND는 local 또는 s3여야 합니다.")


def get_storage() -> Storage:
    """현재 앱에 붙은 저장소."""
    return current_app.extensions["storage"]
