#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=../common/install.sh
source "$(dirname -- "$0")/../common/install.sh"

[[ $# == 1 && -r $1 ]] || die "사용법: sudo bash deploy/ij-info/install.sh /경로/carrier-ca.crt"
command -v cloud-init >/dev/null || die "cloud-init이 포함된 EC2 이미지가 필요합니다."
openssl x509 -in "$1" -noout -checkend 0 || die "Carrier의 공개 신뢰 인증서를 확인하세요."
install_base ij-info apache2

# 공개 인증서만 추출한다. 개인키와 서버별 환경 파일은 AMI에 넣지 않는다.
openssl x509 -in "$1" -out /etc/ij-info/carrier-ca.crt
chmod 0644 /etc/ij-info/carrier-ca.crt
install -m 0644 "$repo/deploy/ij-info/apache.conf" /etc/apache2/sites-available/ij-info.conf
a2enmod proxy proxy_http headers remoteip
a2dissite 000-default
a2ensite ij-info
apache2ctl configtest
systemctl enable apache2.service
enable_service ij-info
