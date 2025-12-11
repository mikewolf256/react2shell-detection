#!/usr/bin/env bash
# react2shell-detect-linux
#
# Lightweight Linux detector for Next.js / React Server Components (RSC)
# versions associated with the React2Shell (CVE-2025-55182) class of issues.
#
# Designed to be run via CrowdStrike RTR:
#   runscript -CloudFile="react2shell-detect-linux"
#
# It:
#   - Scans for vulnerable Next.js versions
#   - Scans for vulnerable react-server-dom* packages (RSC)
#   - Prints a single RESULT line that the Python orchestrator parses
#
# No external dependencies beyond standard GNU tools.

set -euo pipefail

HOSTNAME="$(hostname 2>/dev/null || echo unknown)"
AID="${FALCON_AID:-unknown}"

VULN_NEXTJS=false
VULN_RSC=false
NEXTJS_PATHS=""
RSC_PATHS=""


append_path() {
  local list="$1"
  local new="$2"
  if [ -z "$new" ]; then
    echo "$list"
    return
  fi
  if [ -z "$list" ]; then
    echo "$new"
    return
  fi
  case ";$list;" in
    *";$new;"*) echo "$list" ;;
    *) echo "${list};${new}" ;;
  esac
}


get_pkg_version() {
  local file="$1"
  local line
  line="$(grep -m1 '"version"' "$file" 2>/dev/null || true)"
  if [ -z "$line" ]; then
    echo ""
    return
  fi
  echo "$line" | sed -E 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/'
}


parse_semver() {
  local ver="$1"
  local core="${ver%%-*}"  # strip -canary/-beta suffixes
  local major="${core%%.*}"
  local rest="${core#*.}"
  local minor="${rest%%.*}"
  local patch="${rest##*.}"
  echo "${major:-0} ${minor:-0} ${patch:-0}"
}


is_vuln_react_rsc() {
  # Vulnerable:
  #   react-server-dom* 19.0.x where x<1
  #   react-server-dom* 19.1.x where x<2
  #   react-server-dom* 19.2.x where x<1
  local ver="$1"
  read -r major minor patch < <(parse_semver "$ver")
  if [ "$major" -ne 19 ]; then
    return 1
  fi
  case "$minor" in
    0)
      [ "$patch" -lt 1 ] && return 0 ;;
    1)
      [ "$patch" -lt 2 ] && return 0 ;;
    2)
      [ "$patch" -lt 1 ] && return 0 ;;
  esac
  return 1
}


is_vuln_nextjs() {
  # Simplified advisory:
  #   - 14.3.0-canary.* vulnerable
  #   - All 15.x vulnerable except: 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7
  #   - All 16.x vulnerable except: 16.0.7
  local ver="$1"
  local core="${ver%%-*}"

  if [[ "$ver" == 14.3.0-canary* ]]; then
    return 0
  fi

  read -r major minor patch < <(parse_semver "$core")

  if [ "$major" -eq 15 ]; then
    case "$core" in
      15.0.5|15.1.9|15.2.6|15.3.6|15.4.8|15.5.7)
        return 1 ;;  # patched
      *)
        return 0 ;;  # all other 15.x
    esac
  elif [ "$major" -eq 16 ]; then
    case "$core" in
      16.0.7)
        return 1 ;;  # patched
      *)
        return 0 ;;  # all other 16.x
    esac
  fi

  return 1
}


SEARCH_ROOTS=(
  /opt
  /srv
  /var/www
  /var/www/html
  /app
  /apps
  /home
  /usr/local
  /dockerimages
  /var/lib/docker
)

echo "[*] React RSC detector starting on host ${HOSTNAME} (aid=${AID})"
echo "[*] Searching for vulnerable Next.js and React RSC packages..."


for root in "${SEARCH_ROOTS[@]}"; do
  [ -d "$root" ] || continue

  while IFS= read -r -d '' pkg; do
    if ! grep -q '"name"[[:space:]]*:[[:space:]]*"next"' "$pkg" 2>/dev/null; then
      continue
    fi
    ver="$(get_pkg_version "$pkg")"
    [ -z "$ver" ] && continue

    if is_vuln_nextjs "$ver"; then
      VULN_NEXTJS=true
      pkg_dir="$(dirname "$pkg")"
      NEXTJS_PATHS="$(append_path "$NEXTJS_PATHS" "$pkg_dir")"
      echo "[VULNERABLE] Next.js ${ver} at ${pkg_dir}"
    fi
  done < <(find "$root" -type f -name "package.json" -print0 2>/dev/null)
done


for root in "${SEARCH_ROOTS[@]}"; do
  [ -d "$root" ] || continue

  while IFS= read -r -d '' pkg; do
    if ! grep -q '"name"[[:space:]]*:[[:space:]]*"react-server-dom' "$pkg" 2>/dev/null; then
      continue
    fi
    ver="$(get_pkg_version "$pkg")"
    [ -z "$ver" ] && continue

    if is_vuln_react_rsc "$ver"; then
      VULN_RSC=true
      pkg_dir="$(dirname "$pkg")"
      RSC_PATHS="$(append_path "$RSC_PATHS" "$pkg_dir")"
      echo "[VULNERABLE] React RSC ${ver} at ${pkg_dir}"
    fi
  done < <(find "$root" -type f -name "package.json" -print0 2>/dev/null)
done

echo "[*] Scan complete on ${HOSTNAME}."

echo "RESULT|hostname=${HOSTNAME}|aid=${AID}|vuln_nextjs=${VULN_NEXTJS}|vuln_rsc=${VULN_RSC}|nextjs_paths=${NEXTJS_PATHS}|rsc_paths=${RSC_PATHS}"
