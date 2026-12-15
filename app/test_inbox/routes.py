"""IA-05 테스트 문자 수신함 + 기기 등록 (실습 전용, 진단 범위 제외).

실제 문자를 보낼 수 없으니 여기서 인증번호를 꺼내 본다. D3에 따라
TEST_INBOX_ALLOWED_IPS에 있는 IP만 접근할 수 있다.

수신함 키는 기기 등록으로 발급받는다(D85). 등록하는 길은 둘이다.

- 이 화면의 「휴대폰 등록」 — 브라우저를 휴대폰으로 삼는다. 키가 서버 세션에 남아
  이용자가 키를 옮겨 적을 일이 없다(D99).
- `tools/pass_app.py`(모의 PASS 앱) — 터미널에서 같은 경로를 쓴다.

어느 쪽이든 통신사 명의 확인(MC-03)을 통과해야 키가 나온다.
people.json의 값을 그대로 쓰는 것도 아직 된다.
"""

from __future__ import annotations

from datetime import date
from secrets import token_urlsafe
from uuid import UUID

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.common import carrier
from app.common.client_ip import client_ip
from app.common.crypto import sha256_hex
from app.common.hmac_auth import ip_allowed
from app.common.phone import decrypt_from_inbox, normalize_phone, phone_key, validate_name
from app.common.timeutil import kst_isoformat, now_utc
from app.models import PhoneOtp, TestPhone, db
from app.test_inbox.preview import read_preview_token

bp = Blueprint("test_inbox", __name__, url_prefix="/test-inbox")

# 이 창을 휴대폰으로 등록했을 때 키를 두는 자리. 서버 세션이라 화면에 나오지 않는다.
SESSION_INBOX_KEY = "test_inbox_key"
SESSION_PHONE_MASK = "test_inbox_phone_mask"


@bp.before_request
def _only_allowed_ips():
    """허용 IP가 아니면 화면 자체를 열지 않는다."""
    if request.endpoint == "test_inbox.widget" and current_app.config["TEST_INBOX_WIDGET_FORCE"]:
        # 시연용 강제 위젯은 IP 대신 서명된 미리보기 토큰이 접근을 통제한다.
        return
    if not ip_allowed(client_ip(), current_app.config["TEST_INBOX_ALLOWED_IPS"]):
        current_app.logger.warning("테스트 수신함 접근 거부: ip=%s", client_ip())
        abort(403)


@bp.get("/")
def inbox_page():
    """휴대폰 등록 · 수신함 키 입력 화면."""
    return render_template(
        "test_inbox/inbox.html",
        registered_phone=session.get(SESSION_PHONE_MASK),
    )


@bp.get("/widget")
def widget():
    """로컬 시연용 휴대폰 알림. 간편 미리보기 또는 등록된 기기 세션을 쓴다."""
    if current_app.config["EKYC_ENV"] == "production" and not current_app.config["TEST_INBOX_WIDGET_FORCE"]:
        abort(404)

    preview = request.args.get("preview")
    if preview is not None:
        binding = read_preview_token(preview)
        otp = None
        if binding:
            try:
                otp = db.session.get(PhoneOtp, UUID(binding[0]))
            except ValueError:
                pass
        if (otp is None or not binding or otp.issue_no != binding[1]
                or otp.inbox_ciphertext is None or otp.code_expires_at <= now_utc()):
            return render_template(
                "test_inbox/widget.html", preview_only=True,
                error="인증번호가 만료되었습니다. 왼쪽에서 다시 요청해 주세요."
            ), 410
        phone = db.session.get(TestPhone, otp.phone_key)
        return render_template(
            "test_inbox/widget.html", preview_only=True,
            code=decrypt_from_inbox(otp.verification_id, otp.inbox_ciphertext),
            registered_phone=phone.phone_mask if phone else None,
        )

    registered_phone = session.get(SESSION_PHONE_MASK)
    inbox_key = session.get(SESSION_INBOX_KEY)
    code = None
    if inbox_key:
        phone = db.session.scalars(
            db.select(TestPhone).filter_by(inbox_key_hash=sha256_hex(inbox_key))
        ).one_or_none()
        if phone is None:
            registered_phone = None
        else:
            otp = db.session.scalars(
                db.select(PhoneOtp)
                .where(
                    PhoneOtp.phone_key == phone.phone_key,
                    PhoneOtp.inbox_ciphertext.is_not(None),
                    PhoneOtp.code_expires_at > now_utc(),
                )
                .order_by(PhoneOtp.issued_at.desc())
            ).first()
            if otp:
                code = decrypt_from_inbox(otp.verification_id, otp.inbox_ciphertext)

    return render_template(
        "test_inbox/widget.html",
        preview_only=False,
        code=code,
        registered_phone=registered_phone,
        error=request.args.get("error"),
    )


def _wants_json() -> bool:
    """모의 PASS 앱은 JSON으로 받고, 브라우저는 화면으로 받는다."""
    accept = request.accept_mimetypes
    return accept["application/json"] > accept["text/html"]


def _inbox_error(message: str, status: int, phone_mask: str | None = None):
    """수신함 오류를 요청한 형식으로 돌려준다."""
    if _wants_json():
        return jsonify(error=message, phone_mask=phone_mask), status
    if request.args.get("widget") == "1" and current_app.config["EKYC_ENV"] != "production":
        return render_template("test_inbox/widget.html", error=message), status
    return (
        render_template(
            "test_inbox/inbox.html",
            error=message,
            phone_mask=phone_mask,
            registered_phone=session.get(SESSION_PHONE_MASK),
        ),
        status,
    )


@bp.post("/latest")
def latest():
    """수신함 키로 가장 최근의 유효한 인증번호를 꺼낸다."""
    inbox_key = (request.form.get("inbox_key") or "").strip()
    if not inbox_key:
        # 이 창으로 휴대폰을 등록했으면 그 키를 쓴다. 옮겨 적을 필요가 없다(D99).
        inbox_key = session.get(SESSION_INBOX_KEY) or ""
    if not inbox_key:
        return _inbox_error("휴대폰을 먼저 등록하거나 수신함 키를 입력해 주세요.", 400)

    phone = db.session.scalars(
        db.select(TestPhone).filter_by(inbox_key_hash=sha256_hex(inbox_key))
    ).one_or_none()
    if phone is None:
        return _inbox_error("수신함을 찾을 수 없습니다.", 404)

    otp = db.session.scalars(
        db.select(PhoneOtp)
        .where(
            PhoneOtp.phone_key == phone.phone_key,
            PhoneOtp.inbox_ciphertext.is_not(None),
            PhoneOtp.code_expires_at > now_utc(),
        )
        .order_by(PhoneOtp.issued_at.desc())
    ).first()
    if otp is None:
        return _inbox_error(
            "유효한 인증번호가 없습니다. 인증 화면에서 먼저 발송해 주세요.", 404, phone.phone_mask
        )

    code = decrypt_from_inbox(otp.verification_id, otp.inbox_ciphertext)
    expires_at = kst_isoformat(otp.code_expires_at)
    if _wants_json():
        return jsonify(
            phone_mask=phone.phone_mask,
            code=code,
            code_expires_at=expires_at,
            issue_no=otp.issue_no,
        )
    return render_template(
        "test_inbox/inbox.html",
        phone_mask=phone.phone_mask,
        code=code,
        code_expires_at=expires_at,
        issue_no=otp.issue_no,
    )


@bp.post("/devices")
def register_device():
    """모의 PASS 앱의 기기 등록. 통신사 명의 확인(MC-03)을 통과하면 수신함 키를 준다.

    실제로는 본인 명의 휴대폰을 들고 있다는 것이 수신함의 열쇠다. 실습에서는
    people.json의 inbox_key를 복붙해 왔는데, 그 대신 통신사에 명의를 확인받고
    키를 발급받는 경로를 둔다(D85).

    새로 등록하면 그 번호의 이전 키는 바로 못 쓴다(기기 하나만 유효).
    """
    phone = normalize_phone(request.form.get("phone_number"))
    name = validate_name(request.form.get("name"))
    birth_date = (request.form.get("birth_date") or "").strip()

    if phone is None:
        return _inbox_error("휴대폰번호 형식이 올바르지 않습니다.", 400)
    if name is None:
        return _inbox_error("성명을 입력해 주세요.", 400)
    if not _looks_like_a_date(birth_date):
        return _inbox_error("생년월일은 YYYY-MM-DD 형식으로 입력해 주세요.", 400)

    row = db.session.get(TestPhone, phone_key(phone))
    if row is None:
        # 수신함이 없는 번호다. 통신사를 부르기 전에 끊어 호출을 아낀다.
        return _inbox_error("등록할 수 없습니다. 번호와 명의를 확인해 주세요.", 400)

    try:
        result = carrier.register_device(name, phone, birth_date)
    except carrier.CarrierError as exc:
        current_app.logger.warning("MC-03 실패: %s", exc)
        return _inbox_error("통신사 응답이 없습니다. 통신사 앱이 실행 중인지 확인해 주세요.", 503)

    if not result.matched:
        # W-14와 같은 기준: 어느 항목이 틀렸는지 알려주지 않는다
        current_app.logger.info("기기 등록 거부: reason=%s", result.reason)
        return _inbox_error("등록할 수 없습니다. 번호와 명의를 확인해 주세요.", 403)

    inbox_key = token_urlsafe(24)
    row.inbox_key_hash = sha256_hex(inbox_key)
    db.session.commit()
    current_app.logger.info("기기 등록: phone_mask=%s", row.phone_mask)

    if _wants_json():
        return jsonify(inbox_key=inbox_key, phone_mask=row.phone_mask), 200

    # 브라우저는 이 창을 휴대폰으로 쓴다. 키는 서버 세션에만 두고 화면에 띄우지 않는다 —
    # 실제로도 문자는 기기에 오지 저장소 열쇠를 사람이 옮겨 적지 않는다(D99).
    session[SESSION_INBOX_KEY] = inbox_key
    session[SESSION_PHONE_MASK] = row.phone_mask
    if request.args.get("widget") == "1" and current_app.config["EKYC_ENV"] != "production":
        return redirect(url_for("test_inbox.widget"))
    return redirect(url_for("test_inbox.inbox_page"))


def _looks_like_a_date(value: str) -> bool:
    """YYYY-MM-DD 형태인지만 본다. 실제 대조는 통신사가 한다."""
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return len(value) == 10
