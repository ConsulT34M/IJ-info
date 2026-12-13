#!/usr/bin/env bash
# 각 설치 스크립트에서 불러온다. 처음 만드는 Ubuntu AMI 전용이다.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

install_base() {
    local role=$1 agent
    shift
    [[ $EUID == 0 ]] || die "sudo bash로 실행하세요."
    [[ $role == ij-info || $role == carrier ]] || die "알 수 없는 서버 종류입니다."
    # shellcheck source=/dev/null
    . /etc/os-release
    [[ $ID == ubuntu && $VERSION_ID == 24.04 && $(uname -m) == x86_64 ]] ||
        die "Ubuntu 24.04 LTS x86_64 빌드 서버가 필요합니다."
    [[ -d /run/systemd/system ]] || die "systemd로 부팅한 EC2에서 실행하세요."

    dest=/opt/$role
    [[ ! -e $dest && ! -L $dest ]] || die "$dest 경로가 이미 있습니다. 새 빌드 서버에서 실행하세요."
    [[ ! -e /etc/$role/runtime.env ]] || die "실행 중인 서버 설정이 발견됐습니다."
    if id "$role" >/dev/null 2>&1; then
        die "$role 계정이 이미 있습니다. 새 빌드 서버에서 실행하세요."
    fi
    for agent in amazon-ssm-agent.service snap.amazon-ssm-agent.amazon-ssm-agent.service; do
        if systemctl cat "$agent" >/dev/null 2>&1; then
            systemctl enable "$agent"
            break
        fi
    done
    systemctl cat "$agent" >/dev/null 2>&1 || die "SSM Agent가 포함된 Ubuntu EC2 AMI를 사용하세요."

    umask 022
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates python3-venv rsync openssl "$@"
    useradd --system --user-group --no-create-home --home-dir "$dest" --shell /usr/sbin/nologin "$role"
    install -d -m 0755 "$dest" "/etc/$role"
    install -d -m 0700 -o "$role" -g "$role" "$dest/instance"

    # Ubuntu 기본 Python을 유지하고 앱 전용 Python 3.11을 설치한다.
    local tools
    tools=$(mktemp -d)
    (
        trap 'rm -rf -- "$tools"' EXIT
        python3 -m venv "$tools/uv"
        "$tools/uv/bin/python" -m pip install --no-cache-dir --disable-pip-version-check 'uv==0.12.5'
        export UV_PYTHON_INSTALL_DIR="$dest/python" UV_PYTHON_BIN_DIR="$tools/bin" UV_CACHE_DIR="$tools/cache"
        "$tools/uv/bin/uv" venv --managed-python --python 3.11 "$dest/.venv"
        "$tools/uv/bin/uv" pip install --python "$dest/.venv/bin/python" \
            -r "$repo/requirements.txt" 'gunicorn==23.0.0'
    )

    # 실행에 필요한 소스만 복사한다. .env, 기존 DB, 캐시, 개인키는 복사하지 않는다.
    copy_code "$role" "$dest"
    install -m 0644 "$repo/deploy/common/runtime.py" "$dest/native_runtime.py"
    install -m 0755 "$repo/deploy/$role/bootstrap.sh" "$dest/bootstrap.sh"
    install -m 0644 "$repo/deploy/$role/$role.service" "/etc/systemd/system/$role.service"
    runuser -u "$role" -- "$dest/.venv/bin/python" -B -c 'import boto3, flask, gunicorn, psycopg'
}

copy_code() {
    local role=$1 target=$2
    local -a copy=(rsync -r '--chmod=D755,F644' --exclude=__pycache__ --exclude='.*'
        --exclude=certs --exclude=instance --include='*/')
    if [[ $role == ij-info ]]; then
        "${copy[@]}" --include='*.py' --include='*.html' --include='*.css' \
            --include='*.js' --include='*.svg' --include='*.png' --exclude='*' \
            "$repo/app/" "$target/app/"
        "${copy[@]}" --include='*.py' --include='*.ini' --include='*.mako' --exclude='*' \
            "$repo/migrations/" "$target/migrations/"
        install -d "$target/ops" "$target/samples"
        install -m 0644 "$repo/ops/gunicorn.conf.py" "$target/ops/"
        "${copy[@]}" --include='*.txt' --include='*.md' --exclude='*' \
            "$repo/samples/library/" "$target/samples/library/"
    else
        # Carrier의 패키지 초기화와 공통 함수는 app 하위 모듈을 사용한다.
        "${copy[@]}" --include='*.py' --exclude='*' "$repo/app/" "$target/app/"
        "${copy[@]}" --include='*.py' --exclude='*' "$repo/carrier/" "$target/carrier/"
    fi
    install -D -m 0644 "$repo/samples/people.json" "$target/seed/people.json"
}

enable_service() {
    systemctl daemon-reload
    systemctl enable "$1.service"
    printf '%s 설치 완료. 서비스는 다음 부팅부터 실행합니다.\n' "$1"
}
