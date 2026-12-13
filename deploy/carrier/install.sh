#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=../common/install.sh
source "$(dirname -- "$0")/../common/install.sh"

[[ $# == 0 ]] || die "사용법: sudo bash deploy/carrier/install.sh"
install_base carrier
enable_service carrier
