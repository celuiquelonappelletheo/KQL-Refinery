#!/bin/sh
set -eu
cd "$(dirname "$0")"

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
else
  SUDO="sudo"
fi

. /etc/os-release
case "${VERSION_ID}" in
  12|13) ;;
  *)
    echo "Debian 12 ou 13 requis, pas ${VERSION_ID:-inconnu}." >&2
    exit 1
    ;;
esac

if ! touch /var/cache/apt/archives/partial/.write-test 2>/dev/null; then
  mkdir -p /tmp/registre-apt/partial
  cat > /tmp/registre-apt.conf << 'EOF'
Dir::Cache::archives "/tmp/registre-apt";
EOF
  export APT_CONFIG=/tmp/registre-apt.conf
else
  rm -f /var/cache/apt/archives/partial/.write-test
fi

$SUDO apt-get update
$SUDO apt-get install -y ca-certificates wget python3

wget -q "https://packages.microsoft.com/config/debian/${VERSION_ID}/packages-microsoft-prod.deb" -O /tmp/packages-microsoft-prod.deb
$SUDO dpkg -i /tmp/packages-microsoft-prod.deb
rm -f /tmp/packages-microsoft-prod.deb
$SUDO apt-get update
$SUDO apt-get install -y dotnet-sdk-8.0

DOTNET_BIN="$(command -v dotnet)"
DOTNET_ROOT="$(dirname "$(readlink -f "${DOTNET_BIN}")")"
printf 'export DOTNET_ROOT=%s\nexport PATH="$DOTNET_ROOT:$PATH"\n' "${DOTNET_ROOT}" > .env
# shellcheck disable=SC1091
. ./.env

dotnet build kusto-parser/kusto-parser/kusto-parser.csproj
PYTHONPATH=. python3 -m unittest tests.test_audit tests.test_graph
echo "Prêt. Charge .env avant chaque audit : . ./.env"
