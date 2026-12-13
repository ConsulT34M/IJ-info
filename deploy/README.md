# IJ-INFO와 Carrier 네이티브 AMI 준비

기존 Docker 개발 환경은 그대로 사용한다. 이 폴더는 서울 리전의 Ubuntu Server 24.04 LTS x86_64 EC2에서 앱용과 더미 통신사용 AMI를 따로 만들 때 쓴다. Terraform의 실행 폴더는 별도 저장소인 `Infrastructure/as-is/ij-info/stack`이다.

| 단계 | IJ-INFO | Carrier |
| --- | --- | --- |
| AMI 제작용 서버에서 1회 | [install.sh](ij-info/install.sh) | [install.sh](carrier/install.sh) |
| 새 인스턴스가 부팅될 때 | [ij-info.service](ij-info/ij-info.service) → [bootstrap.sh](ij-info/bootstrap.sh) | [carrier.service](carrier/carrier.service) → [bootstrap.sh](carrier/bootstrap.sh) |
| 설치 위치 | `/opt/ij-info` | `/opt/carrier` |
| 실행 경로 | ALB → Apache 80 → Gunicorn `127.0.0.1:8000` | 피어링 → Gunicorn `10.30.1.10:8443` |
| 상태 저장 | RDS PostgreSQL과 이미지 전용 S3 | `/opt/carrier/instance/carrier.sqlite3` |
| 부팅 설정 | cloud-init과 Secrets Manager | SSM Parameter Store의 SecureString 3개 |

## 1. 배포하지 않고 검사하기

저장소 최상위에서 Python 3.11과 `requirements.txt`가 설치된 Linux 환경을 사용한다. 테스트는 임시 인증서와 모의 AWS 응답만 쓴다.

```bash
for file in deploy/{common,ij-info,carrier}/*.sh; do bash -n "$file" || exit 1; done
python -m pytest -q deploy/tests
systemd-analyze verify deploy/ij-info/ij-info.service deploy/carrier/carrier.service
```

이후 단계는 실제로 AMI를 제작하고 배포하기로 결정한 뒤 진행한다. 설치 스크립트는 OS 패키지, 사용자, 서비스와 Apache 설정을 변경한다. 개발 PC나 기존 서비스 서버에서 실행하지 않는다.

## 2. AMI 제작용 EC2 두 대 준비

1. 서울 리전에서 SSM Agent와 cloud-init이 있는 Ubuntu 24.04 x86_64 EC2 두 대를 준비한다. 설치 중에는 Ubuntu 패키지 저장소, PyPI, [uv의 Python 배포본](https://docs.astral.sh/uv/guides/install-python/)에 접근할 수 있어야 한다. 실제 Carrier 서브넷에는 인터넷 기본 경로가 없으므로 별도 빌드 환경에서 설치한다.
2. 각 빌드 서버에 같은 버전의 프로젝트 소스를 준비한다. `.env`, `instance/`, 기존 DB, 개인키, 실사용자 데이터는 빌드 서버로 보내지 않는다. AMI는 원본 소스 폴더가 들어 있는 디스크도 포함한다.
3. Carrier 인증서는 IP SAN에 `10.30.1.10`이 있어야 한다. 발급한 CA의 공개 인증서 또는 실습용 자체 서명 인증서의 공개 부분만 IJ-INFO 빌드 서버에 준비한다. 외부 ALB에서 사용하는 ACM 인증서는 이 파일과 별개다.

각 서버의 프로젝트 최상위에서 해당 명령 하나만 실행한다.

```bash
# IJ-INFO 빌드 서버에서만 실행
sudo bash deploy/ij-info/install.sh /tmp/carrier-ca.crt
```

```bash
# Carrier 빌드 서버에서만 실행
sudo bash deploy/carrier/install.sh
```

[공통 설치 코드](common/install.sh)는 전용 계정을 만들고 Python 3.11, 가상환경, Gunicorn과 앱 의존성을 설치한다. 두 서버에 같은 `samples/people.json`의 합성 명부를 복사한다. 기존 설치 경로나 계정이 발견되면 덮어쓰지 않고 중단한다.

설치가 끝나면 해당 서버에서 `systemctl is-enabled ij-info` 또는 `systemctl is-enabled carrier`로 자동 실행 등록을 확인한다. 앱 서버에서는 `sudo apache2ctl configtest`도 확인한다. 설치 시 IJ-INFO와 Carrier 서비스를 시작하거나 AWS 비밀값을 읽지 않는다. 빌드 서버에서 운영 설정을 내려받기 전에 [EC2 이미지 생성](https://docs.aws.amazon.com/ko_kr/AWSEC2/latest/UserGuide/creating-an-ami-ebs.html)으로 AMI를 각각 만든다.

## 3. Carrier 최초 부팅 전에 준비할 값

서울 리전 Parameter Store에 다음 세 값을 모두 `SecureString`으로 따로 등록한다. 파라미터 이름은 [runtime.py](common/runtime.py)와 일치해야 한다.

| 파라미터 | 내용 |
| --- | --- |
| `/ij-info/asis/carrier/config` | 아래 4개 필드가 들어 있는 JSON 문자열 |
| `/ij-info/asis/carrier/tls-cert` | 서버 인증서 PEM 본문. 체인이 있으면 서버 인증서부터 적는다. |
| `/ij-info/asis/carrier/tls-key` | 해당 인증서와 짝이 맞는 비밀번호 없는 PEM 개인키. 줄바꿈을 보존한다. |

`config`에 필요한 이름은 `carrier/subscriber-key`, `carrier/rrn-key`, `carrier/ci-key`, `ekyc/phone/carrier-client-key`다. 앞의 세 값은 각각 32바이트 키를 Base64로 인코딩한 문자열이다.

- IJ-INFO의 `ekyc/ci-key`와 Carrier의 `carrier/ci-key`는 같은 값이어야 한다.
- `ekyc/phone/carrier-client-key`도 두 서버에서 같은 값을 사용한다. 양쪽의 전체 시크릿 파일을 공유할 필요는 없다.
- Carrier 인스턴스 역할에 세 항목의 `ssm:GetParameters` 권한이 필요하다. 현재 양쪽 서버의 [AmazonSSMManagedInstanceCore](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMManagedInstanceCore.html)는 파라미터 조회를 폭넓게 허용한다. Carrier 전용 고객 관리형 KMS 키를 사용하고 해당 키의 [복호화 권한](https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html)을 Carrier 역할에 한정하는 것을 권장한다. 이 키와 별도 권한 설정은 현재 Terraform에 포함돼 있지 않다.

Carrier는 부팅할 때 SSM을 통해 세 항목을 읽는다. 인증서의 유효기간, IP SAN, 개인키 일치 여부를 확인하고 `/run/carrier/`에 권한 600으로 저장한다. 그 뒤 SQLite 테이블을 만들고 비어 있는 가입자 명부와 누락된 실습 클라이언트만 초기화한다. 재시작 시 기존 가입자와 클라이언트 등록을 덮어쓰지 않는다. 연동 키를 변경하면 기존 등록 정보도 함께 갱신해야 한다.

## 4. IJ-INFO 최초 부팅 전에 준비할 값

두 AMI ID와 도메인을 Terraform 입력 파일에 넣는다. 처음에는 예시와 같이 `start_app = false`를 명시한다. 이때도 Carrier와 RDS 등은 생성 대상이다.

- Terraform이 만드는 앱 시크릿은 빈 컨테이너다. 출력 `app_secret_arn`에 해당하는 Secrets Manager의 SecretString에 아래 필드가 있는 JSON을 등록한다. 각 이름은 슬래시를 포함한 최상위 키다.
- RDS의 `ekyc` DB에 앱 계정을 마련한다. 관리 환경에서 대상 DB와 마이그레이션 계정을 확인하고 `flask --app app db upgrade`를 한 번 실행한다. 각 앱 서버가 부팅할 때마다 마이그레이션을 실행하지 않는다.
- RDS의 모의 진위확인 대장에도 같은 합성 명부를 준비한다. 개발용 `flask seed`와 `python -m carrier.seed`는 로컬 개발 시크릿을 생성하므로 운영 부팅 단계에서 호출하지 않는다.

| JSON 키 | 형식 |
| --- | --- |
| `ekyc/db` | `postgresql+psycopg://<user>:<password>@<host>:5432/ekyc?sslmode=require` 형식. `verify-ca`, `verify-full`도 사용할 수 있다. |
| `ekyc/flask-secret` | 모든 앱 인스턴스에서 공유할 Flask 서명 키 |
| `ekyc/phone/carrier-client-key` | Carrier에 등록한 연동 값 |
| `ekyc/rrn-key`, `ekyc/mois-key`, `ekyc/ci-key`, `ekyc/admin-otp-key` | 각 32바이트를 Base64로 인코딩 |
| `ekyc/phone/phone-hmac-key`, `ekyc/phone/otp-hmac-key`, `ekyc/phone/inbox-key`, `ekyc/phone/match-token-key` | 각 32바이트를 Base64로 인코딩 |
| `ekyc/clients/<client_id>/hmac` | 위탁사를 등록했다면 DB에 저장된 참조 이름과 일치하는 값도 포함한다. |

실행 설정과 DB 준비 후 `start_app = true`로 전환한다. Terraform의 cloud-init이 `/etc/ij-info/runtime.env`를 만든다. 서비스는 이 파일의 `IJ_APP_SECRET_ARN`을 이용해 JSON을 `/run/ij-info/secrets.json`에 권한 600으로 저장하고 Gunicorn을 시작한다. 시크릿을 갱신하면 서비스 재시작 때 다시 읽는다. 인스턴스의 `/run`에서 변경한 값은 Secrets Manager로 자동 반영되지 않는다.

## 5. 기동 후 점검

```bash
# IJ-INFO 서버에서 확인
systemctl status ij-info apache2 --no-pager
curl -fsS http://127.0.0.1/healthz
curl -fsS --cacert /etc/ij-info/carrier-ca.crt https://10.30.1.10:8443/healthz
sudo journalctl -u ij-info -n 30 --no-pager
```

```bash
# Carrier 서버에서 확인
systemctl status carrier --no-pager
sudo journalctl -u carrier -n 30 --no-pager
```

`/healthz`는 서버가 응답하는지 확인한다. 배포 시에는 두 ALB 대상의 상태, 가상 가입자 인증, RDS 공유 세션, 임시 이미지 삭제와 RKX 웹훅도 따로 확인한다. 만료 작업인 `session_cleanup`, `expire`, `purge`는 한 곳에서 정기 실행해야 한다. 이 설치 스크립트는 배치 작업이나 Terraform을 실행하지 않는다.
