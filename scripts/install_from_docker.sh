#!/usr/bin/env bash
# One-command Docker install for the AISIX gateway.
#
# Pulls (or loads) a gateway image, writes a file-mode config under a host
# directory, starts a host-network container, and checks that the listeners
# answer. Admin is on by default; the generated admin key is stored in
# admin.env and is never printed.
#
# Usage:
#   sudo scripts/install_from_docker.sh [options]
#   sudo scripts/install_from_docker.sh --upgrade [options]
#   sudo scripts/install_from_docker.sh --uninstall [options]
#   sudo scripts/install_from_docker.sh --status [options]
#   scripts/install_from_docker.sh --help
#
# Options (flag wins over the environment variable):
#   --image REF              AISIX_IMAGE
#                            default: ghcr.io/asterfusion/aster-ai-gateway:latest
#                            Pin a release with --image, for example
#                            ghcr.io/asterfusion/aster-ai-gateway:1.15.0
#   --image-tar FILE         AISIX_IMAGE_TAR     offline `docker load` archive
#                            Without --image, the loaded image is the one run.
#   --name NAME              AISIX_CONTAINER_NAME  default: aster-ai-gateway
#   --base-dir DIR           AISIX_BASE_DIR
#                            default: <directory of this script>/aisix
#                            mounted at /etc/aisix:rw
#                            When this is omitted and a container of the
#                            same name exists, --force, --upgrade, --status
#                            and --uninstall use the host directory that
#                            container mounts at /etc/aisix. An explicit
#                            path that differs from that mount is refused
#                            before anything is changed.
#   --proxy-addr ADDR        AISIX_PROXY_ADDR    default: 0.0.0.0:8090
#   --admin-addr ADDR        AISIX_ADMIN_ADDR    default: 127.0.0.1:3001
#   --no-admin               AISIX_NO_ADMIN=1    set admin.enabled: false
#   --metrics-addr ADDR      AISIX_METRICS_ADDR  default: 127.0.0.1:9094
#   --cpuset LIST            AISIX_CPUSET        default: 0-3; empty = no pinning
#   --log-max-size SIZE      AISIX_LOG_MAX_SIZE  default: 20M
#   --log-max-file N         AISIX_LOG_MAX_FILE  default: 10
#   --log-level LEVEL        AISIX_LOG_LEVEL     default: info
#   --config-template FILE   AISIX_CONFIG_TEMPLATE
#                            optional; when given, this file is used instead
#                            of the config embedded in this script
#   --allow-local-image      AISIX_ALLOW_LOCAL_IMAGE=1
#                            if docker pull fails, use a local copy of the image
#   --force                  replace an existing container of the same name
#   --upgrade                change the image and keep the configuration
#   --uninstall              remove the container and keep the configuration
#   --status                 report container and listener state
#   --help
#
# Installation needs only this script. The default config is embedded
# below: the active settings of config.example.yaml, without comments, the
# etcd section, or the sample admin key. Keep that embedded config in sync
# when config.example.yaml changes. --config-template overrides it.
# The default image tag is latest, which moves. A newer template can
# contain keys the running image rejects; validation or boot then fails
# with the gateway's own error. Pass --image to pin a release, or
# --config-template with a file that matches the image.
#
# File-mode notes:
#   etcd and resources_file are mutually exclusive, so the generated config
#   sets resources_file to /etc/aisix/resources.yaml and does not enable etcd.
#   The live admin key is injected from admin.env as AISIX_ADMIN__ADMIN_KEYS.
#   config.yaml does not interpolate ${VAR}. A resources file holding only
#   `_format_version: "2"` is valid.
#   resources.yaml is mode 600, owned by 10001:999. Backups of that file,
#   including those the Admin API writes later, are mode 600 as well.
#
# Image pull:
#   install, --force and --upgrade pull the image. A failed pull exits
#   non-zero and leaves the existing container and files untouched, unless
#   --allow-local-image / AISIX_ALLOW_LOCAL_IMAGE=1 is set or --image-tar
#   was used. The final summary says when a local image was used.
#
# Stopping a container:
#   The gateway treats SIGTERM as the start of a drain. /readyz becomes
#   503 immediately, then the process keeps accepting for at least
#   shutdown.min_drain_secs (default 30 when the key or the shutdown
#   block is absent). AISIX_SHUTDOWN__MIN_DRAIN_SECS overrides the file.
#   After that minimum it waits, with no deadline of its own, until no
#   request is in flight. Listeners then close, and log flush can take up
#   to 5 more seconds. --force rewrites config.yaml before the old
#   container is stopped, so the stop timeout is taken from the config
#   and environment the old container actually started with.
#   docker stop waits for that minimum drain, then 120 seconds for
#   in-flight streams, then 15 seconds for the rest of shutdown. After
#   that the container is killed. An idle container normally exits during
#   the minimum drain. A stop can therefore take a few minutes.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null && pwd)"
DEFAULT_BASE_DIR="${SCRIPT_DIR}/aisix"

IMAGE="${AISIX_IMAGE:-ghcr.io/asterfusion/aster-ai-gateway:latest}"
IMAGE_TAR="${AISIX_IMAGE_TAR:-}"
IMAGE_EXPLICIT=0
[[ -n "${AISIX_IMAGE+x}" ]] && IMAGE_EXPLICIT=1
NAME="${AISIX_CONTAINER_NAME:-aster-ai-gateway}"
BASE_DIR="${AISIX_BASE_DIR:-$DEFAULT_BASE_DIR}"
BASE_DIR_EXPLICIT=0
[[ -n "${AISIX_BASE_DIR+x}" ]] && BASE_DIR_EXPLICIT=1
PROXY_ADDR="${AISIX_PROXY_ADDR:-0.0.0.0:8090}"
ADMIN_ADDR="${AISIX_ADMIN_ADDR:-127.0.0.1:3001}"
METRICS_ADDR="${AISIX_METRICS_ADDR:-127.0.0.1:9094}"
CPUSET="${AISIX_CPUSET-0-3}"
LOG_MAX_SIZE="${AISIX_LOG_MAX_SIZE:-20M}"
LOG_MAX_FILE="${AISIX_LOG_MAX_FILE:-10}"
LOG_LEVEL="${AISIX_LOG_LEVEL:-info}"
CONFIG_TEMPLATE="${AISIX_CONFIG_TEMPLATE:-}"
CONFIG_TEMPLATE_EXPLICIT=0
[[ -n "${AISIX_CONFIG_TEMPLATE+x}" ]] && CONFIG_TEMPLATE_EXPLICIT=1
NO_ADMIN=0
case "${AISIX_NO_ADMIN:-}" in
  1|true|TRUE|yes|YES) NO_ADMIN=1 ;;
esac
ALLOW_LOCAL_IMAGE=0
case "${AISIX_ALLOW_LOCAL_IMAGE:-}" in
  1|true|TRUE|yes|YES) ALLOW_LOCAL_IMAGE=1 ;;
esac
USED_LOCAL_IMAGE=0
USED_IMAGE_TAR=0
STOP_TIMEOUT=0
# Seconds after the minimum drain during which an in-flight stream may finish.
IN_FLIGHT_GRACE_SECS=120
# Log flush is capped at 5s; the rest covers listener close and process exit.
POST_DRAIN_SECS=15

FORCE=0
ACTION=install
SELF_CHECK_SECS=45
PREV_NAME=""
ROLLBACK_ARMED=0
FRESH_ROLLBACK=0
BACKUP_STAMP=""
TMPFILES=()
NEW_PRIVATE_TMP=""
CPUSET_SET=0
LOG_MAX_SIZE_SET=0
LOG_MAX_FILE_SET=0
[[ -n "${AISIX_CPUSET+x}" ]] && CPUSET_SET=1
[[ -n "${AISIX_LOG_MAX_SIZE+x}" ]] && LOG_MAX_SIZE_SET=1
[[ -n "${AISIX_LOG_MAX_FILE+x}" ]] && LOG_MAX_FILE_SET=1

usage() {
  awk 'NR==1 { next } /^set -euo pipefail$/ { exit } { sub(/^# ?/, ""); print }' "$0"
}

die() {
  echo "install_from_docker.sh: $*" >&2
  exit 1
}

cleanup() {
  local f
  for f in "${TMPFILES[@]+"${TMPFILES[@]}"}"; do
    rm -f "$f"
  done
}
trap cleanup EXIT

new_private_tmp() {
  NEW_PRIVATE_TMP="$(mktemp)"
  chmod 600 "$NEW_PRIVATE_TMP"
  TMPFILES+=("$NEW_PRIVATE_TMP")
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

abs_path() {
  local p=$1
  if [[ "$p" = /* ]]; then
    printf '%s\n' "$p"
  else
    printf '%s\n' "$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
  fi
}

host_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'amd64\n' ;;
    aarch64|arm64) printf 'arm64\n' ;;
    *) die "unsupported architecture: $(uname -m) (need amd64 or arm64)" ;;
  esac
}

split_addr() {
  local addr=$1
  ADDR_HOST="${addr%:*}"
  ADDR_PORT="${addr##*:}"
  [[ "$ADDR_HOST" != "$addr" && -n "$ADDR_PORT" ]] || die "address must be host:port, got: $addr"
  [[ "$ADDR_PORT" =~ ^[0-9]+$ ]] || die "address must be host:port, got: $addr"
}

curl_hostport() {
  local addr=$1
  split_addr "$addr"
  if [[ "$ADDR_HOST" = "0.0.0.0" || "$ADDR_HOST" = "::" || "$ADDR_HOST" = "[::]" ]]; then
    printf '127.0.0.1:%s\n' "$ADDR_PORT"
  else
    printf '%s:%s\n' "$ADDR_HOST" "$ADDR_PORT"
  fi
}

port_in_use() {
  local addr=$1 host port
  split_addr "$addr"
  host="$ADDR_HOST"
  port="$ADDR_PORT"
  if [[ "$host" = "0.0.0.0" || "$host" = "::" || "$host" = "[::]" ]]; then
    host=127.0.0.1
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -lnt "( sport = :$port )" 2>/dev/null | grep -q ":$port"
    return
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$host" "$port" <<'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.3)
try:
    s.connect((host, port))
except OSError:
    sys.exit(1)
else:
    sys.exit(0)
finally:
    s.close()
PY
    return
  fi
  timeout 1 bash -c "echo >/dev/tcp/${host}/${port}" >/dev/null 2>&1
}

normalize_http_code() {
  local code=$1
  if [[ "$code" =~ ^[0-9]{3}$ ]]; then
    printf '%s' "$code"
  else
    printf '000'
  fi
}

http_code() {
  local url=$1 code
  # curl -w already prints 000 when the connection fails; do not append another.
  code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 5 "$url" 2>/dev/null || true)"
  normalize_http_code "$code"
}

http_code_with_admin_key() {
  local url=$1 keyfile=$2 hdr code
  new_private_tmp
  hdr="$NEW_PRIVATE_TMP"
  # Header file keeps the key off curl's command line. printf is a builtin,
  # so the key is not an argv of an external process either.
  {
    printf 'Authorization: Bearer '
    admin_key_from_file "$keyfile"
    printf '\n'
  } >"$hdr"
  code="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 5 \
    -H @"$hdr" "$url" 2>/dev/null || true)"
  rm -f "$hdr"
  normalize_http_code "$code"
}

admin_key_from_file() {
  local file=$1 line key=""
  [[ -f "$file" ]] || die "admin key file not found: $file"
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      AISIX_ADMIN__ADMIN_KEYS=*) key="${line#AISIX_ADMIN__ADMIN_KEYS=}" ;;
    esac
  done <"$file"
  [[ -n "$key" ]] || die "admin key file $file has no AISIX_ADMIN__ADMIN_KEYS= line"
  printf '%s' "$key"
}

container_exists() {
  docker inspect "$NAME" >/dev/null 2>&1
}

container_running() {
  [[ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || true)" = "true" ]]
}

container_image() {
  docker inspect -f '{{.Config.Image}}' "$NAME"
}

show_logs() {
  echo "---- docker logs $NAME ----" >&2
  docker logs --tail 80 "$NAME" >&2 || true
  echo "---- end logs ----" >&2
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --image) IMAGE="${2:-}"; IMAGE_EXPLICIT=1; shift 2 ;;
      --image=*) IMAGE="${1#*=}"; IMAGE_EXPLICIT=1; shift ;;
      --image-tar) IMAGE_TAR="${2:-}"; shift 2 ;;
      --image-tar=*) IMAGE_TAR="${1#*=}"; shift ;;
      --name) NAME="${2:-}"; shift 2 ;;
      --name=*) NAME="${1#*=}"; shift ;;
      --base-dir) BASE_DIR="${2:-}"; BASE_DIR_EXPLICIT=1; shift 2 ;;
      --base-dir=*) BASE_DIR="${1#*=}"; BASE_DIR_EXPLICIT=1; shift ;;
      --proxy-addr) PROXY_ADDR="${2:-}"; shift 2 ;;
      --proxy-addr=*) PROXY_ADDR="${1#*=}"; shift ;;
      --admin-addr) ADMIN_ADDR="${2:-}"; shift 2 ;;
      --admin-addr=*) ADMIN_ADDR="${1#*=}"; shift ;;
      --metrics-addr) METRICS_ADDR="${2:-}"; shift 2 ;;
      --metrics-addr=*) METRICS_ADDR="${1#*=}"; shift ;;
      --cpuset) CPUSET="${2-}"; CPUSET_SET=1; shift 2 ;;
      --cpuset=*) CPUSET="${1#*=}"; CPUSET_SET=1; shift ;;
      --log-max-size) LOG_MAX_SIZE="${2:-}"; LOG_MAX_SIZE_SET=1; shift 2 ;;
      --log-max-size=*) LOG_MAX_SIZE="${1#*=}"; LOG_MAX_SIZE_SET=1; shift ;;
      --log-max-file) LOG_MAX_FILE="${2:-}"; LOG_MAX_FILE_SET=1; shift 2 ;;
      --log-max-file=*) LOG_MAX_FILE="${1#*=}"; LOG_MAX_FILE_SET=1; shift ;;
      --log-level) LOG_LEVEL="${2:-}"; shift 2 ;;
      --log-level=*) LOG_LEVEL="${1#*=}"; shift ;;
      --config-template) CONFIG_TEMPLATE="${2:-}"; CONFIG_TEMPLATE_EXPLICIT=1; shift 2 ;;
      --config-template=*) CONFIG_TEMPLATE="${1#*=}"; CONFIG_TEMPLATE_EXPLICIT=1; shift ;;
      --allow-local-image) ALLOW_LOCAL_IMAGE=1; shift ;;
      --no-admin) NO_ADMIN=1; shift ;;
      --force) FORCE=1; shift ;;
      --upgrade) ACTION=upgrade; shift ;;
      --uninstall) ACTION=uninstall; shift ;;
      --status) ACTION=status; shift ;;
      --help|-h) usage; exit 0 ;;
      *) die "unknown option: $1 (see --help)" ;;
    esac
  done

  [[ -n "$IMAGE" ]] || die "--image must not be empty"
  [[ -n "$NAME" ]] || die "--name must not be empty"
  [[ -n "$BASE_DIR" ]] || die "--base-dir must not be empty"
  [[ "$LOG_MAX_FILE" =~ ^[0-9]+$ ]] || die "--log-max-file must be an integer"
  case "$LOG_LEVEL" in
    trace|debug|info|warn|error) ;;
    *) die "--log-level must be one of: trace, debug, info, warn, error" ;;
  esac
  split_addr "$PROXY_ADDR"
  split_addr "$ADMIN_ADDR"
  split_addr "$METRICS_ADDR"
}

preflight_root_docker() {
  [[ "$(id -u)" -eq 0 ]] || die "must run as root"
  need_cmd docker
  need_cmd openssl
  need_cmd curl
  need_cmd awk
  docker info >/dev/null 2>&1 || die "Docker is not available"
  host_arch >/dev/null
}

check_cpuset() {
  local n
  [[ -z "$CPUSET" ]] && return 0
  n="$(nproc 2>/dev/null || echo 0)"
  if [[ "$CPUSET" = "0-3" && "$n" -gt 0 && "$n" -lt 4 ]]; then
    die "default --cpuset 0-3 needs at least 4 CPUs (this host has $n); pass --cpuset with a valid list or --cpuset ''"
  fi
}

check_ports() {
  local debug_enabled debug_addr
  if port_in_use "$PROXY_ADDR"; then
    die "proxy port is already in use: $PROXY_ADDR"
  fi
  if [[ "$NO_ADMIN" -eq 0 ]] && port_in_use "$ADMIN_ADDR"; then
    die "admin port is already in use: $ADMIN_ADDR"
  fi
  if port_in_use "$METRICS_ADDR"; then
    die "metrics port is already in use: $METRICS_ADDR"
  fi
  debug_enabled=1
  debug_addr="127.0.0.1:9091"
  if [[ -f "${BASE_DIR}/config.yaml" ]]; then
    debug_enabled="$(awk '
      $0 ~ /^  debug:[[:space:]]*$/ { in_debug=1; next }
      in_debug && $0 ~ /^  [A-Za-z0-9_]+:/ { in_debug=0 }
      in_debug && $0 ~ /^    enabled:[[:space:]]*false/ { print 0; exit }
      in_debug && $0 ~ /^    enabled:[[:space:]]*true/ { print 1; exit }
    ' "${BASE_DIR}/config.yaml")"
    debug_enabled="${debug_enabled:-1}"
    debug_addr="$(awk '
      $0 ~ /^  debug:[[:space:]]*$/ { in_debug=1; next }
      in_debug && $0 ~ /^  [A-Za-z0-9_]+:/ { in_debug=0 }
      in_debug && $0 ~ /^    addr:[[:space:]]*/ {
        gsub(/"/, "", $2); print $2; exit
      }
    ' "${BASE_DIR}/config.yaml")"
    debug_addr="${debug_addr:-127.0.0.1:9091}"
  fi
  if [[ "$debug_enabled" = "1" ]] && port_in_use "$debug_addr"; then
    die "debug port is already in use: $debug_addr (the template enables observability.debug by default)"
  fi
}

ensure_template() {
  [[ "$CONFIG_TEMPLATE_EXPLICIT" -eq 1 ]] || return 0
  [[ -n "$CONFIG_TEMPLATE" ]] || die "--config-template must not be empty"
  [[ -f "$CONFIG_TEMPLATE" ]] || die "config template not found: $CONFIG_TEMPLATE"
  CONFIG_TEMPLATE="$(abs_path "$CONFIG_TEMPLATE")"
}

canonical_dir() {
  local p=$1
  if [[ -d "$p" ]]; then
    (cd "$p" && pwd -P)
  elif [[ "$p" = /* ]]; then
    printf '%s\n' "$p"
  else
    printf '%s\n' "$(pwd -P)/$p"
  fi
}

container_base_mount() {
  local src
  src="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/etc/aisix"}}{{.Source}}{{end}}{{end}}' "$NAME")"
  [[ -n "$src" ]] || die "container $NAME has no /etc/aisix mount"
  canonical_dir "$src"
}

# When the caller did not name a base dir, follow the existing container's
# mount. An explicit path that differs is refused before anything is touched.
resolve_base_dir_from_container() {
  local mounted explicit
  container_exists || return 0
  mounted="$(container_base_mount)"
  if [[ "$BASE_DIR_EXPLICIT" -eq 0 ]]; then
    BASE_DIR="$mounted"
    return 0
  fi
  explicit="$(canonical_dir "$BASE_DIR")"
  if [[ "$explicit" != "$mounted" ]]; then
    die "base dir $explicit does not match the directory container $NAME mounts at /etc/aisix ($mounted)"
  fi
  BASE_DIR="$mounted"
}

image_id() {
  docker image inspect -f '{{.Id}}' "$1"
}

image_version() {
  docker run --rm --entrypoint /usr/local/bin/aisix "$1" --version
}

print_image_identity() {
  local ref=$1 label=${2:-image} version digest
  if ! version="$(image_version "$ref" 2>/dev/null)"; then
    die "image $ref does not look like an AISIX gateway image (aisix --version failed)"
  fi
  digest="$(image_id "$ref")"
  echo "${label}: $ref"
  echo "version: $version"
  echo "digest:  $digest"
  if docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" | grep -q .; then
    docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" | sed '/^$/d' | sed 's/^/repo digest: /'
  fi
  echo "arch:    $(docker image inspect -f '{{.Architecture}}' "$ref")"
}

load_or_pull_image() {
  local load_out loaded=() line
  if [[ -n "$IMAGE_TAR" ]]; then
    [[ -f "$IMAGE_TAR" ]] || die "image tar not found: $IMAGE_TAR"
    echo "loading image from $IMAGE_TAR"
    load_out="$(docker load -i "$IMAGE_TAR")"
    printf '%s\n' "$load_out"
    while IFS= read -r line; do
      case "$line" in
        "Loaded image: "*) loaded+=("${line#Loaded image: }") ;;
        "Loaded image ID: "*) loaded+=("${line#Loaded image ID: }") ;;
      esac
    done <<<"$load_out"
    if [[ "$IMAGE_EXPLICIT" -eq 0 ]]; then
      if [[ "${#loaded[@]}" -eq 1 ]]; then
        IMAGE="${loaded[0]}"
        echo "using loaded image $IMAGE"
      elif [[ "${#loaded[@]}" -eq 0 ]]; then
        die "docker load did not report a loaded image; pass --image with the loaded tag"
      else
        die "docker load reported more than one image (${loaded[*]}); pass --image with the one to run"
      fi
    fi
    USED_IMAGE_TAR=1
  else
    echo "pulling $IMAGE"
    if ! docker pull "$IMAGE"; then
      if [[ "$ALLOW_LOCAL_IMAGE" -eq 1 ]] && docker image inspect "$IMAGE" >/dev/null 2>&1; then
        echo "pull of $IMAGE failed; using the local copy because --allow-local-image is set" >&2
        echo "local version: $(image_version "$IMAGE" 2>/dev/null || echo unknown)" >&2
        echo "local digest:  $(image_id "$IMAGE")" >&2
        USED_LOCAL_IMAGE=1
      else
        die "failed to pull $IMAGE; not using a local copy. Pass --allow-local-image to use one, or --image-tar for an offline archive."
      fi
    fi
  fi
  docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE is not present after pull/load; pass --image with the loaded tag"
}

check_image_arch() {
  local img_arch host
  img_arch="$(docker image inspect -f '{{.Architecture}}' "$IMAGE")"
  host="$(host_arch)"
  [[ "$img_arch" = "$host" ]] || die "image architecture $img_arch does not match host $host"
}

prepare_base_dir() {
  mkdir -p "$BASE_DIR"
  BASE_DIR="$(cd "$BASE_DIR" && pwd)"
  chown 10001:999 "$BASE_DIR"
  chmod 755 "$BASE_DIR"
}

secure_resources_files() {
  local f
  if [[ -f "${BASE_DIR}/resources.yaml" ]]; then
    chown 10001:999 "${BASE_DIR}/resources.yaml"
    chmod 600 "${BASE_DIR}/resources.yaml"
  fi
  # An earlier version of this script left resources.yaml and its backups
  # at 644. Tighten those leftovers whenever this script touches the dir.
  for f in "${BASE_DIR}"/resources.yaml.bak.*; do
    [[ -f "$f" ]] || continue
    chown 10001:999 "$f"
    chmod 600 "$f"
  done
}

backup_existing_files() {
  BACKUP_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
  if [[ -f "${BASE_DIR}/config.yaml" ]]; then
    cp -a "${BASE_DIR}/config.yaml" "${BASE_DIR}/config.yaml.bak.${BACKUP_STAMP}"
    echo "backed up config.yaml to config.yaml.bak.${BACKUP_STAMP}"
  fi
  if [[ -f "${BASE_DIR}/resources.yaml" ]]; then
    cp -a "${BASE_DIR}/resources.yaml" "${BASE_DIR}/resources.yaml.bak.${BACKUP_STAMP}"
    chmod 600 "${BASE_DIR}/resources.yaml.bak.${BACKUP_STAMP}"
    echo "backed up resources.yaml to resources.yaml.bak.${BACKUP_STAMP}"
  fi
}

restore_backups() {
  [[ -n "$BACKUP_STAMP" ]] || return 0
  if [[ -f "${BASE_DIR}/config.yaml.bak.${BACKUP_STAMP}" ]]; then
    cp -a "${BASE_DIR}/config.yaml.bak.${BACKUP_STAMP}" "${BASE_DIR}/config.yaml"
  elif [[ -f "${BASE_DIR}/config.yaml" ]]; then
    # Fresh install created this file; a failed install must not leave it behind
    # for another gateway that shares the directory.
    rm -f "${BASE_DIR}/config.yaml"
  fi
  if [[ -f "${BASE_DIR}/resources.yaml.bak.${BACKUP_STAMP}" ]]; then
    cp -a "${BASE_DIR}/resources.yaml.bak.${BACKUP_STAMP}" "${BASE_DIR}/resources.yaml"
  fi
  secure_resources_files
}

resolve_existing_base_dir() {
  if [[ -d "$BASE_DIR" ]]; then
    BASE_DIR="$(cd "$BASE_DIR" && pwd)"
  elif [[ "$BASE_DIR" != /* ]]; then
    BASE_DIR="$(pwd)/${BASE_DIR}"
  fi
}

refuse_if_base_dir_mounted_elsewhere() {
  local id name src dest
  [[ -d "$BASE_DIR" ]] || return 0
  while read -r id name; do
    [[ -n "$id" ]] || continue
    [[ "$name" = "$NAME" || "$name" = "${NAME}-aisix-prev" ]] && continue
    while read -r src dest; do
      [[ -n "$src" ]] || continue
      if [[ -d "$src" ]]; then
        src="$(cd "$src" && pwd)"
      fi
      if [[ "$src" = "$BASE_DIR" ]]; then
        die "base dir $BASE_DIR is already mounted by container $name; refusing to rewrite its configuration"
      fi
    done < <(docker inspect -f '{{range .Mounts}}{{.Source}} {{.Destination}}{{println .}}{{end}}' "$id")
  done < <(docker ps -a --format '{{.ID}} {{.Names}}')
}

ensure_admin_env() {
  local keyfile="${BASE_DIR}/admin.env" key
  if [[ -f "$keyfile" ]]; then
    chown root:root "$keyfile"
    chmod 600 "$keyfile"
    echo "keeping existing $keyfile"
    return 0
  fi
  umask 077
  key="$(openssl rand -hex 32)"
  printf 'AISIX_ADMIN__ADMIN_KEYS=%s\n' "$key" >"$keyfile"
  unset key
  chown root:root "$keyfile"
  chmod 600 "$keyfile"
  echo "wrote admin key file $keyfile"
}

ensure_resources() {
  local f="${BASE_DIR}/resources.yaml"
  if [[ -f "$f" ]]; then
    echo "keeping existing $f"
  else
    printf '_format_version: "2"\n' >"$f"
    echo "wrote $f"
  fi
  chown 10001:999 "$f"
  chmod 600 "$f"
}

# Embedded copy of the active settings in config.example.yaml. Keep this
# in sync when that file changes. Comments, the etcd section, and the
# sample admin key are omitted on purpose.
write_embedded_config() {
  local dest=$1
  {
    printf 'resources_file: "/etc/aisix/resources.yaml"\n\n'
    printf 'proxy:\n  addr: "%s"\n\n' "$PROXY_ADDR"
    printf 'admin:\n'
    if [[ "$NO_ADMIN" -eq 1 ]]; then
      printf '  enabled: false\n'
    fi
    printf '  addr: "%s"\n\n' "$ADMIN_ADDR"
    printf 'observability:\n'
    printf '  service_name: "aisix"\n'
    printf '  log_level: "%s"\n' "$LOG_LEVEL"
    printf '  access_log: true\n'
    printf '  metrics:\n'
    printf '    labels: {}\n'
    printf '    prometheus:\n'
    printf '      enabled: true\n'
    printf '      path: "/metrics"\n'
    printf '      addr: "%s"\n' "$METRICS_ADDR"
    printf '  debug:\n'
    printf '    enabled: true\n'
    printf '    addr: "127.0.0.1:9091"\n'
    printf '  heap_profiling:\n'
    printf '    auto_dump:\n'
    printf '      enabled: true\n'
    printf '      thresholds: [0.8, 0.9]\n'
    printf '      dir: "/var/lib/aisix/heap"\n'
    printf '      keep: 5\n\n'
    printf 'cache:\n  backend: "memory"\n\n'
    printf 'ratelimit:\n  backend: "memory"\n\n'
    printf 'upstream:\n  pool_idle_timeout_secs: 30\n\n'
    printf 'downstream:\n  idle_timeout_secs: 0\n\n'
    printf 'shutdown:\n  min_drain_secs: 30\n'
  } >"$dest"
}

generate_config() {
  local src=$1 dest=$2 tmp
  if [[ "$CONFIG_TEMPLATE_EXPLICIT" -eq 0 ]]; then
    write_embedded_config "$dest"
    chown 10001:999 "$dest"
    chmod 644 "$dest"
    return 0
  fi
  new_private_tmp
  tmp="$NEW_PRIVATE_TMP"
  awk -v proxy_addr="$PROXY_ADDR" \
      -v admin_addr="$ADMIN_ADDR" \
      -v metrics_addr="$METRICS_ADDR" \
      -v log_level="$LOG_LEVEL" \
      -v no_admin="$NO_ADMIN" '
    function fail(msg) {
      print "install_from_docker.sh: " msg > "/dev/stderr"
      exit 2
    }
    BEGIN {
      in_etcd=0; in_proxy=0; in_admin=0; in_obs=0; in_metrics=0; in_prom=0
      in_admin_keys=0
      saw_proxy_addr=0; saw_admin_addr=0; saw_admin_keys=0
      saw_log_level=0; saw_access_log=0; saw_prom_addr=0
      saw_proxy=0; saw_admin=0; saw_obs=0; saw_etcd=0
      print "resources_file: \"/etc/aisix/resources.yaml\""
      print ""
    }
    /^etcd:[[:space:]]*$/ { in_etcd=1; saw_etcd=1; next }
    in_etcd {
      if ($0 ~ /^[A-Za-z0-9_]+:/) { in_etcd=0 }
      else next
    }
    /^proxy:[[:space:]]*$/ { in_proxy=1; in_admin=0; in_obs=0; saw_proxy=1; print; next }
    /^admin:[[:space:]]*$/ {
      in_proxy=0; in_admin=1; in_obs=0; saw_admin=1
      print
      if (no_admin == 1) print "  enabled: false"
      next
    }
    /^observability:[[:space:]]*$/ { in_proxy=0; in_admin=0; in_obs=1; saw_obs=1; print; next }
    /^[A-Za-z0-9_]+:/ {
      in_proxy=0; in_admin=0; in_obs=0; in_metrics=0; in_prom=0; in_admin_keys=0
    }
    in_admin && /^  admin_keys:[[:space:]]*$/ { in_admin_keys=1; saw_admin_keys=1; next }
    in_admin_keys {
      if ($0 ~ /^    / || $0 ~ /^[[:space:]]*$/) next
      in_admin_keys=0
    }
    in_proxy && /^  addr:[[:space:]]*/ {
      print "  addr: \"" proxy_addr "\""
      saw_proxy_addr=1
      next
    }
    in_admin && /^  addr:[[:space:]]*/ {
      print "  addr: \"" admin_addr "\""
      saw_admin_addr=1
      next
    }
    in_obs && /^  log_level:[[:space:]]*/ {
      print "  log_level: \"" log_level "\""
      saw_log_level=1
      next
    }
    in_obs && /^  access_log:[[:space:]]*/ {
      print "  access_log: true"
      saw_access_log=1
      next
    }
    in_obs && /^  metrics:[[:space:]]*$/ { in_metrics=1; in_prom=0; print; next }
    in_metrics && /^    prometheus:[[:space:]]*$/ { in_prom=1; print; next }
    in_prom && /^      addr:[[:space:]]*/ {
      print "      addr: \"" metrics_addr "\""
      saw_prom_addr=1
      next
    }
    in_metrics && /^  [A-Za-z0-9_]+:/ { in_metrics=0; in_prom=0 }
    in_prom && /^    [A-Za-z0-9_]+:/ { in_prom=0 }
    { print }
    END {
      if (!saw_etcd) fail("template is missing a top-level etcd: section")
      if (!saw_proxy || !saw_proxy_addr) fail("template is missing proxy.addr")
      if (!saw_admin || !saw_admin_addr) fail("template is missing admin.addr")
      if (!saw_admin_keys) fail("template is missing admin.admin_keys")
      if (!saw_obs || !saw_log_level) fail("template is missing observability.log_level")
      if (!saw_access_log) fail("template is missing observability.access_log")
      if (!saw_prom_addr) fail("template is missing observability.metrics.prometheus.addr")
    }
  ' "$src" >"$tmp" || die "failed to generate config.yaml from $src (template structure changed, or the file is not the expected example config)"

  if grep -q 'admin-local-only-change-me' "$tmp"; then
    die "generated config still contains the sample admin key; refusing to install"
  fi
  if grep -q '^etcd:' "$tmp"; then
    die "generated config still contains an etcd section; etcd and resources_file cannot both be set"
  fi
  mv "$tmp" "$dest"
  chown 10001:999 "$dest"
  chmod 644 "$dest"
}

preserve_upgrade_runtime() {
  local old_cpuset old_size old_file
  old_cpuset="$(docker inspect -f '{{.HostConfig.CpusetCpus}}' "$NAME")"
  old_size="$(docker inspect -f '{{index .HostConfig.LogConfig.Config "max-size"}}' "$NAME")"
  old_file="$(docker inspect -f '{{index .HostConfig.LogConfig.Config "max-file"}}' "$NAME")"
  if [[ "$CPUSET_SET" -eq 0 ]]; then
    CPUSET="$old_cpuset"
  fi
  if [[ "$LOG_MAX_SIZE_SET" -eq 0 && -n "$old_size" ]]; then
    LOG_MAX_SIZE="$old_size"
  fi
  if [[ "$LOG_MAX_FILE_SET" -eq 0 && -n "$old_file" ]]; then
    LOG_MAX_FILE="$old_file"
  fi
}

validate_resources() {
  local image=$1
  echo "validating ${BASE_DIR}/resources.yaml with $image"
  if ! docker run --rm \
      -v "${BASE_DIR}:/etc/aisix:ro" \
      --entrypoint /usr/local/bin/aisix \
      "$image" validate --resources /etc/aisix/resources.yaml; then
    echo "install_from_docker.sh: aisix validate --resources failed." >&2
    echo "If this image is older than the embedded default config, pass --config-template" >&2
    echo "with a file that matches the image, or pick an image that matches the template." >&2
    return 1
  fi
}

run_container() {
  local image=$1
  local -a args=(
    -d
    --name "$NAME"
    --network host
    --restart unless-stopped
    --env-file "${BASE_DIR}/admin.env"
    -v "${BASE_DIR}:/etc/aisix:rw"
    --log-driver json-file
    --log-opt "max-size=${LOG_MAX_SIZE}"
    --log-opt "max-file=${LOG_MAX_FILE}"
  )
  if [[ -n "$CPUSET" ]]; then
    args+=(--cpuset-cpus "$CPUSET")
  fi
  docker run "${args[@]}" "$image" >/dev/null
}

read_runtime_addrs_from_config() {
  local cfg="${BASE_DIR}/config.yaml"
  [[ -f "$cfg" ]] || die "config.yaml not found in $BASE_DIR"
  PROXY_ADDR="$(awk '$0 ~ /^proxy:/{p=1;next} p && $0 ~ /^  addr:/{gsub(/"/,"",$2); print $2; exit} $0 ~ /^[A-Za-z0-9_]+:/{p=0}' "$cfg")"
  ADMIN_ADDR="$(awk '$0 ~ /^admin:/{p=1;next} p && $0 ~ /^  addr:/{gsub(/"/,"",$2); print $2; exit} $0 ~ /^[A-Za-z0-9_]+:/{p=0}' "$cfg")"
  METRICS_ADDR="$(awk '
    $0 ~ /^observability:/{o=1;next}
    o && $0 ~ /^  metrics:/{m=1;next}
    m && $0 ~ /^    prometheus:/{p=1;next}
    p && $0 ~ /^      addr:/{gsub(/"/,"",$2); print $2; exit}
    $0 ~ /^[A-Za-z0-9_]+:/{o=0;m=0;p=0}
  ' "$cfg")"
  if awk '$0 ~ /^admin:/{p=1;next} p && $0 ~ /^  enabled:[[:space:]]*false/{found=1} $0 ~ /^[A-Za-z0-9_]+:/{p=0} END{exit found?0:1}' "$cfg"; then
    NO_ADMIN=1
  else
    NO_ADMIN=0
  fi
  [[ -n "$PROXY_ADDR" && -n "$METRICS_ADDR" ]] || die "could not read listen addresses from $cfg"
  if [[ "$NO_ADMIN" -eq 0 && -z "$ADMIN_ADDR" ]]; then
    die "could not read admin.addr from $cfg"
  fi
}

self_check() {
  local deadline now proxy metrics admin code restarts
  proxy="$(curl_hostport "$PROXY_ADDR")"
  metrics="$(curl_hostport "$METRICS_ADDR")"
  deadline=$((SECONDS + SELF_CHECK_SECS))
  echo "waiting up to ${SELF_CHECK_SECS}s for health checks"
  while true; do
    now=$SECONDS
    restarts="$(docker inspect -f '{{.RestartCount}}' "$NAME" 2>/dev/null || echo missing)"
    if [[ "$restarts" != "0" ]]; then
      show_logs
      echo "install_from_docker.sh: container RestartCount is $restarts, expected 0" >&2
      return 1
    fi
    if ! container_running; then
      show_logs
      echo "install_from_docker.sh: container $NAME is not running" >&2
      return 1
    fi
    if [[ "$(http_code "http://${proxy}/livez")" = "200" \
       && "$(http_code "http://${proxy}/readyz")" = "200" \
       && "$(http_code "http://${metrics}/metrics")" = "200" ]]; then
      break
    fi
    if (( now >= deadline )); then
      show_logs
      echo "install_from_docker.sh: timed out waiting for /livez, /readyz and /metrics to return 200" >&2
      echo "If the container exited on config load, the embedded default config or --config-template file may contain keys this image rejects." >&2
      echo "Pass --config-template with a file that matches the image." >&2
      return 1
    fi
    sleep 1
  done

  if [[ "$NO_ADMIN" -eq 0 ]]; then
    admin="$(curl_hostport "$ADMIN_ADDR")"
    code="$(http_code "http://${admin}/admin/v1/models")"
    if [[ "$code" != "401" ]]; then
      show_logs
      echo "install_from_docker.sh: Admin API without a key returned HTTP $code, expected 401" >&2
      return 1
    fi
    code="$(http_code_with_admin_key "http://${admin}/admin/v1/models" "${BASE_DIR}/admin.env")"
    if [[ "$code" != "200" ]]; then
      show_logs
      echo "install_from_docker.sh: Admin API with the generated key returned HTTP $code, expected 200" >&2
      return 1
    fi
  fi

  restarts="$(docker inspect -f '{{.RestartCount}}' "$NAME")"
  if [[ "$restarts" != "0" ]]; then
    show_logs
    echo "install_from_docker.sh: container RestartCount is $restarts, expected 0" >&2
    return 1
  fi
}

wait_until_live() {
  local deadline proxy
  proxy="$(curl_hostport "$PROXY_ADDR")"
  deadline=$((SECONDS + SELF_CHECK_SECS))
  while (( SECONDS < deadline )); do
    if container_running && [[ "$(http_code "http://${proxy}/livez")" = "200" ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

print_summary() {
  echo
  echo "AISIX gateway is running"
  echo "  proxy:   http://${PROXY_ADDR}"
  if [[ "$NO_ADMIN" -eq 0 ]]; then
    echo "  admin:   http://${ADMIN_ADDR}"
  else
    echo "  admin:   disabled"
  fi
  echo "  metrics: http://${METRICS_ADDR}/metrics"
  echo "  logs:    docker logs -f $NAME"
  echo "  key file: ${BASE_DIR}/admin.env"
  if [[ "$USED_IMAGE_TAR" -eq 1 ]]; then
    echo "  image source: loaded from $IMAGE_TAR"
  elif [[ "$USED_LOCAL_IMAGE" -eq 1 ]]; then
    echo "  image source: local copy of $IMAGE (pull failed; --allow-local-image)"
  else
    echo "  image source: pulled $IMAGE"
  fi
}

read_min_drain_secs() {
  local cfg=$1 val="" env_val=""
  if [[ -f "$cfg" ]]; then
    val="$(awk '
      $0 ~ /^shutdown:[[:space:]]*\{/ {
        if (match($0, /min_drain_secs:[[:space:]]*"?[0-9]+"?/)) {
          s = substr($0, RSTART, RLENGTH)
          gsub(/[^0-9]/, "", s)
          print s
          exit
        }
        print "unparsed"
        exit
      }
      $0 ~ /^shutdown:[[:space:]]*($|#)/ { in_s=1; next }
      in_s && $0 ~ /^[^[:space:]#]/ { in_s=0 }
      in_s && $0 ~ /^[[:space:]]+min_drain_secs:[[:space:]]*/ {
        line=$0
        sub(/^[^:]*:[[:space:]]*/, "", line)
        sub(/[[:space:]]+#.*$/, "", line)
        gsub(/["'\''[:space:]]/, "", line)
        print line
        exit
      }
    ' "$cfg")"
  fi
  if container_exists; then
    env_val="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$NAME" \
      | awk -F= '$1=="AISIX_SHUTDOWN__MIN_DRAIN_SECS" { print $2; exit }')"
  fi
  if [[ "$env_val" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$env_val"
  elif [[ "$val" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$val"
  elif [[ -n "$val" ]]; then
    die "could not parse shutdown.min_drain_secs from $cfg"
  else
    printf '30\n'
  fi
}

capture_stop_timeout() {
  local drain
  drain="$(read_min_drain_secs "${BASE_DIR}/config.yaml")"
  STOP_TIMEOUT=$((drain + IN_FLIGHT_GRACE_SECS + POST_DRAIN_SECS))
}

stop_container_gracefully() {
  local target=$1
  # --force captures the timeout before it rewrites config.yaml. Keep that
  # value: the old container is still running with the previous drain.
  if [[ "$STOP_TIMEOUT" -eq 0 ]]; then
    capture_stop_timeout
  fi
  echo "stopping $target; this can take up to ${STOP_TIMEOUT}s (minimum drain, then up to ${IN_FLIGHT_GRACE_SECS}s for in-flight streams, then shutdown)"
  docker stop -t "$STOP_TIMEOUT" "$target" >/dev/null
}

park_existing_container() {
  PREV_NAME="${NAME}-aisix-prev"
  if docker inspect "$PREV_NAME" >/dev/null 2>&1; then
    docker rm -f "$PREV_NAME" >/dev/null
  fi
  stop_container_gracefully "$NAME"
  docker rename "$NAME" "$PREV_NAME"
}

restore_parked_container() {
  if docker inspect "$NAME" >/dev/null 2>&1; then
    docker rm -f "$NAME" >/dev/null || true
  fi
  if [[ -n "$PREV_NAME" ]] && docker inspect "$PREV_NAME" >/dev/null 2>&1; then
    docker rename "$PREV_NAME" "$NAME"
    docker start "$NAME" >/dev/null
    # The replacement may have been started with a different --proxy-addr.
    # Probe the restored container's own listen address from the restored config.
    if [[ -f "${BASE_DIR}/config.yaml" ]]; then
      read_runtime_addrs_from_config
    fi
    if wait_until_live; then
      echo "restored previous container $NAME" >&2
    else
      echo "restored previous container $NAME but it did not become live" >&2
    fi
  fi
}

drop_parked_container() {
  if [[ -n "$PREV_NAME" ]] && docker inspect "$PREV_NAME" >/dev/null 2>&1; then
    docker rm -f "$PREV_NAME" >/dev/null
  fi
  PREV_NAME=""
}

rollback_on_failure() {
  local rc=$?
  if [[ "$ROLLBACK_ARMED" -eq 1 ]]; then
    echo "replacement failed; rolling back" >&2
    restore_backups
    restore_parked_container
  elif [[ "$FRESH_ROLLBACK" -eq 1 ]]; then
    echo "fresh install failed; restoring previous configuration" >&2
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    restore_backups
  fi
  cleanup
  return "$rc"
}

do_install() {
  local replacing=0
  preflight_root_docker
  check_cpuset
  ensure_template

  if container_exists; then
    if [[ "$FORCE" -ne 1 ]]; then
      die "container $NAME already exists; pass --force to replace it"
    fi
    replacing=1
  fi

  resolve_base_dir_from_container
  resolve_existing_base_dir
  refuse_if_base_dir_mounted_elsewhere
  # Capture the running container's drain settings before --force rewrites config.yaml.
  if [[ "$replacing" -eq 1 ]]; then
    capture_stop_timeout
  fi
  # A fresh install must notice a port conflict before it rewrites a base dir
  # that another gateway may already be using. --force skips this check because
  # the container being replaced still holds those ports.
  if [[ "$replacing" -eq 0 ]]; then
    check_ports
  fi

  load_or_pull_image
  check_image_arch
  print_image_identity "$IMAGE"

  prepare_base_dir
  secure_resources_files
  backup_existing_files
  if [[ "$replacing" -eq 0 ]]; then
    FRESH_ROLLBACK=1
    trap rollback_on_failure EXIT
  fi
  ensure_admin_env
  ensure_resources
  generate_config "$CONFIG_TEMPLATE" "${BASE_DIR}/config.yaml"
  if ! validate_resources "$IMAGE"; then
    restore_backups
    FRESH_ROLLBACK=0
    trap cleanup EXIT
    exit 1
  fi

  if [[ "$replacing" -eq 1 ]]; then
    park_existing_container
    ROLLBACK_ARMED=1
    trap rollback_on_failure EXIT
  fi
  check_ports

  if ! run_container "$IMAGE"; then
    show_logs
    if [[ "$replacing" -eq 1 ]]; then
      restore_backups
      restore_parked_container
      ROLLBACK_ARMED=0
      trap cleanup EXIT
    else
      docker rm -f "$NAME" >/dev/null 2>&1 || true
      restore_backups
      FRESH_ROLLBACK=0
      trap cleanup EXIT
    fi
    die "failed to start container $NAME"
  fi

  if ! self_check; then
    if [[ "$replacing" -eq 1 ]]; then
      restore_backups
      restore_parked_container
      ROLLBACK_ARMED=0
      trap cleanup EXIT
    else
      docker rm -f "$NAME" >/dev/null 2>&1 || true
      restore_backups
      FRESH_ROLLBACK=0
      trap cleanup EXIT
    fi
    exit 1
  fi

  ROLLBACK_ARMED=0
  FRESH_ROLLBACK=0
  trap cleanup EXIT
  drop_parked_container
  print_summary
}

do_upgrade() {
  local old_image old_image_id
  preflight_root_docker
  container_exists || die "container $NAME does not exist; install first"
  resolve_base_dir_from_container
  [[ -f "${BASE_DIR}/config.yaml" ]] || die "config.yaml not found in $BASE_DIR; cannot upgrade"
  [[ -f "${BASE_DIR}/admin.env" ]] || die "admin.env not found in $BASE_DIR; cannot upgrade"
  [[ -f "${BASE_DIR}/resources.yaml" ]] || die "resources.yaml not found in $BASE_DIR; cannot upgrade"

  BASE_DIR="$(cd "$BASE_DIR" && pwd)"
  read_runtime_addrs_from_config
  preserve_upgrade_runtime
  check_cpuset
  capture_stop_timeout
  old_image="$(container_image)"
  # Record the image ID before a moving tag such as latest is pulled again.
  old_image_id="$(docker inspect -f '{{.Image}}' "$NAME")"

  echo "current image:"
  print_image_identity "$old_image_id" "image"

  load_or_pull_image
  check_image_arch
  echo "upgrade image:"
  print_image_identity "$IMAGE" "image"
  echo "upgrading $NAME from $old_image ($old_image_id) to $IMAGE ($(image_id "$IMAGE"))"
  validate_resources "$IMAGE"
  # Tighten modes only after the pull succeeded, so a failed pull leaves files untouched.
  secure_resources_files

  park_existing_container
  ROLLBACK_ARMED=1
  trap rollback_on_failure EXIT

  if ! run_container "$IMAGE"; then
    echo "new image failed to start; rolling back to $old_image_id" >&2
    restore_parked_container
    PREV_NAME=""
    ROLLBACK_ARMED=0
    trap cleanup EXIT
    show_logs
    die "upgrade failed; restored $old_image_id"
  fi

  if ! self_check; then
    echo "new image failed health checks; rolling back to $old_image_id" >&2
    restore_parked_container
    PREV_NAME=""
    ROLLBACK_ARMED=0
    trap cleanup EXIT
    die "upgrade failed; restored $old_image_id"
  fi

  ROLLBACK_ARMED=0
  trap cleanup EXIT
  drop_parked_container
  print_summary
}

do_uninstall() {
  preflight_root_docker
  if container_exists; then
    resolve_base_dir_from_container
  fi
  BASE_DIR="$(cd "$BASE_DIR" 2>/dev/null && pwd || printf '%s' "$BASE_DIR")"
  if container_exists; then
    stop_container_gracefully "$NAME"
    docker rm "$NAME" >/dev/null
    echo "removed container $NAME"
  else
    echo "container $NAME is not present"
  fi
  echo "kept configuration in $BASE_DIR"
}

do_status() {
  preflight_root_docker
  if container_exists; then
    resolve_base_dir_from_container
  fi
  if [[ -d "$BASE_DIR" ]]; then
    BASE_DIR="$(cd "$BASE_DIR" && pwd)"
  fi
  echo "name:     $NAME"
  echo "base dir: $BASE_DIR"
  if ! container_exists; then
    echo "container: absent"
    exit 1
  fi
  echo "container: $(docker inspect -f '{{.State.Status}}' "$NAME")"
  echo "image:     $(container_image)"
  echo "restarts:  $(docker inspect -f '{{.RestartCount}}' "$NAME")"
  if [[ -f "${BASE_DIR}/config.yaml" ]]; then
    read_runtime_addrs_from_config
    echo "proxy:     $PROXY_ADDR  livez=$(http_code "http://$(curl_hostport "$PROXY_ADDR")/livez") readyz=$(http_code "http://$(curl_hostport "$PROXY_ADDR")/readyz")"
    if [[ "$NO_ADMIN" -eq 0 ]]; then
      echo "admin:     $ADMIN_ADDR  no-key=$(http_code "http://$(curl_hostport "$ADMIN_ADDR")/admin/v1/models")"
    else
      echo "admin:     disabled"
    fi
    echo "metrics:   $METRICS_ADDR  $(http_code "http://$(curl_hostport "$METRICS_ADDR")/metrics")"
  fi
  if [[ -f "${BASE_DIR}/admin.env" ]]; then
    echo "key file:  ${BASE_DIR}/admin.env"
  fi
}

parse_args "$@"

case "$ACTION" in
  install) do_install ;;
  upgrade) do_upgrade ;;
  uninstall) do_uninstall ;;
  status) do_status ;;
esac
