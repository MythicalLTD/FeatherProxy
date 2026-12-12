#!/usr/bin/env bash
# Writes packaging/changelog.yaml (read by nfpm) from CHANGELOG.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

VERSION="${VERSION:-}"
if [[ -z "${VERSION}" ]]; then
  if git describe --tags --exact-match >/dev/null 2>&1; then
    VERSION="$(git describe --tags --exact-match | sed 's/^v//')"
  elif git describe --tags >/dev/null 2>&1; then
    VERSION="$(git describe --tags | sed 's/^v//')"
  else
    VERSION="0.0.0"
  fi
fi

VERSION="${VERSION#v}"
TAG="v${VERSION}"
MAINTAINER="${DEB_MAINTAINER:-MythicalSystems <support@mythicalsystems.org>}"
CHANGELOG_YAML="${ROOT}/packaging/changelog.yaml"
CHANGELOG_MD="${ROOT}/CHANGELOG.md"

extract_release_notes() {
  local notes=""
  if [[ -f "${CHANGELOG_MD}" ]]; then
    notes="$(
      awk -v tag="${TAG}" '
        $0 ~ "^## " tag "$" { capture=1; next }
        capture && /^## / { exit }
        capture && /^### / {
          section=$0
          sub(/^### /, "", section)
          if (section != "") {
            printf("%s:\n", section)
          }
          next
        }
        capture && /^[-*] / {
          sub(/^[-*] /, "", $0)
          print
        }
      ' "${CHANGELOG_MD}" \
        | head -n 40
    )"
  fi

  if [[ -z "${notes}" ]]; then
    notes="See CHANGELOG.md for release notes."
  fi

  printf '%s' "${notes}"
}

release_date() {
  local date=""
  if date="$(git log -1 --format=%cs "refs/tags/${TAG}" 2>/dev/null)" && [[ -n "${date}" ]]; then
    printf '%s' "${date}"
    return 0
  fi

  if date="$(git log -1 --format=%cs "HEAD" 2>/dev/null)" && [[ -n "${date}" ]]; then
    printf '%s' "${date}"
    return 0
  fi

  date -u +%Y-%m-%d
}

notes="$(extract_release_notes)"
iso_date="$(release_date)T00:00:00Z"

mapfile -t note_lines < <(printf '%s\n' "${notes}")

{
  printf '%s\n' "- semver: ${VERSION}"
  printf '%s\n' "  date: ${iso_date}"
  printf '%s\n' "  packager: ${MAINTAINER}"
  printf '%s\n' "  changes:"
  for line in "${note_lines[@]}"; do
    [[ -z "${line}" ]] && continue
    printf '%s\n' "    - note: |-"
    printf '%s\n' "        ${line}"
  done
} > "${CHANGELOG_YAML}"

echo "Generated ${CHANGELOG_YAML} for version ${VERSION}"
