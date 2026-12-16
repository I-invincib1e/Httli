#!/bin/sh
set -eu

REPO="I-invincib1e/Httli"
BIN_NAME="httli"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required command '$1' not found." >&2
        exit 1
    fi
}

download() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "Error: curl or wget is required to download httli." >&2
        exit 1
    fi
}

detect_os() {
    case "$(uname -s)" in
        Linux*)  echo "linux" ;;
        Darwin*) echo "darwin" ;;
        *)
            echo "Error: unsupported OS '$(uname -s)'. See https://github.com/${REPO}/releases for manual downloads." >&2
            exit 1
            ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  echo "amd64" ;;
        arm64|aarch64) echo "arm64" ;;
        *)
            echo "Error: unsupported architecture '$(uname -m)'." >&2
            exit 1
            ;;
    esac
}

verify_sha256() {
    archive_path="$1"
    checksum_file="$2"
    archive_name="$(basename "$archive_path")"
    expected="$(awk -v f="$archive_name" '$2 == f || $2 == ("./" f) || $2 == ("*" f) { print $1; exit }' "$checksum_file")"
    if [ -z "$expected" ]; then
        echo "Error: checksum entry for '${archive_name}' not found in checksums.txt." >&2
        exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_path" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_path" | awk '{print $1}')"
    else
        echo "Error: sha256sum or shasum is required to verify download integrity." >&2
        exit 1
    fi
    if [ "$expected" != "$actual" ]; then
        echo "Error: checksum mismatch for ${archive_name} (expected ${expected}, got ${actual})." >&2
        exit 1
    fi
}

need_cmd tar
need_cmd awk
need_cmd mktemp

OS="$(detect_os)"
ARCH="$(detect_arch)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ -n "${HTTLI_VERSION:-}" ]; then
    TAG="$HTTLI_VERSION"
    case "$TAG" in
        v*) ;;
        *) TAG="v${TAG}" ;;
    esac
else
    RELEASE_JSON="${TMP_DIR}/release.json"
    download "https://api.github.com/repos/${REPO}/releases/latest" "$RELEASE_JSON"
    TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$RELEASE_JSON" | head -n 1)"
    if [ -z "$TAG" ]; then
        echo "Error: could not determine latest release tag from GitHub." >&2
        exit 1
    fi
fi

VERSION="${TAG#v}"
ARCHIVE_NAME="${BIN_NAME}_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="${HTTLI_DOWNLOAD_BASE:-https://github.com/${REPO}/releases/download/${TAG}}"

echo "Installing ${BIN_NAME} ${TAG} (${OS}/${ARCH})..."
download "${BASE_URL}/${ARCHIVE_NAME}" "${TMP_DIR}/${ARCHIVE_NAME}"
download "${BASE_URL}/checksums.txt" "${TMP_DIR}/checksums.txt"
verify_sha256 "${TMP_DIR}/${ARCHIVE_NAME}" "${TMP_DIR}/checksums.txt"

tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "$TMP_DIR"

if [ -n "${HTTLI_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="$HTTLI_INSTALL_DIR"
elif [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
else
    INSTALL_DIR="${HOME}/.local/bin"
fi

mkdir -p "$INSTALL_DIR"
cp "${TMP_DIR}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"
chmod 755 "${INSTALL_DIR}/${BIN_NAME}"

echo "Installed ${BIN_NAME} to ${INSTALL_DIR}/${BIN_NAME}"
"${INSTALL_DIR}/${BIN_NAME}" version

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo "Note: add ${INSTALL_DIR} to your PATH:"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac
