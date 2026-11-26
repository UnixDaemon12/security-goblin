#!/usr/bin/env bash
# Security Goblin (CLI: aegis) Linux installer. It installs a binary you have
# already built or downloaded and verified; it never downloads anything.
#
#   Per-user CLI (unchanged, no root):
#     install-linux.sh ARTIFACT EXPECTED_SHA256 EXISTING_ABSOLUTE_BIN_DIR
#   System service (root):
#     install-linux.sh --system [--low-ports] [--lxc] [--root DIR] ARTIFACT EXPECTED_SHA256
#     install-linux.sh --system-upgrade [--root DIR] ARTIFACT EXPECTED_SHA256
#     install-linux.sh --system-uninstall [--purge] [--root DIR]
#
# --root DIR installs into an alternate root (image builds, tests): accounts
# are created with useradd --root, units enabled with systemctl --root, and
# nothing on the running host is started, stopped or reloaded.
#
# The artifact's checksum and ELF magic are checked on a private copy before
# anything else changes: no user, directory, key or settings file is created
# for an artifact that fails.
#
# LXC containers: Proxmox and similar hosts often inject systemd drop-ins
# that blank LoadCredential= and the sandboxing (namespaces do not work in
# an unprivileged container). --system detects LXC (systemd-detect-virt -c,
# then /run/systemd/container; with --root only ROOT/run/systemd/container)
# or takes --lxc, and then uses a fallback: the master key file is owned by
# the service user (mode 0400) and named by AEGIS_MASTER_KEY_FILE in the
# drop-in 20-lxc-master-key.conf. The sandbox is reduced there; the
# installer says so. See docs/operations.md.
set -euo pipefail
fail() { printf '%s\n' "$1" >&2; exit 1; }

user_main() {
[[ $# == 3 ]] || fail 'Usage: install-linux.sh ARTIFACT EXPECTED_SHA256 EXISTING_ABSOLUTE_BIN_DIR (or --system, --system-upgrade, --system-uninstall)'
[[ $(uname -s) == Linux ]] || fail 'Linux is required.'
[[ $EUID != 0 ]] || fail 'Run as an unprivileged user, not root.'
source_file=$1
expected=$2
bin_dir=${3%/}
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail 'Expected SHA256 must be 64 lowercase hex characters.'
[[ -f $source_file && ! -L $source_file ]] || fail 'Artifact must be a regular, non-symlink file.'
[[ $bin_dir == /* && -d $bin_dir && ! -L $bin_dir ]] || fail 'Destination must be an existing absolute directory.'
[[ $(cd -- "$bin_dir" && pwd -P) == "$bin_dir" ]] || fail 'Destination must not contain symlink or dot components.'
[[ -O $bin_dir && -w $bin_dir ]] || fail 'Destination must be owned and writable by the current user.'
[[ ! -e $bin_dir/aegis && ! -L $bin_dir/aegis ]] || fail 'Destination already exists; no overwrite performed.'
command -v sha256sum >/dev/null || fail 'sha256sum is required.'
umask 077
tmp=$(mktemp "$bin_dir/.aegis-install.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
cat -- "$source_file" > "$tmp"
actual=$(sha256sum -- "$tmp")
actual=${actual%% *}
[[ $actual == "$expected" ]] || fail 'Artifact checksum mismatch.'
magic=$(od -An -tx1 -N4 -- "$tmp" | tr -d ' \n')
[[ $magic == 7f454c46 ]] || fail 'Artifact must be a Linux ELF binary.'
chmod 700 "$tmp"
# Exact-target hard link: a late directory/symlink must never become a container.
# GNU-compatible ln -T is required; unsupported options fail closed, no fallback.
ln -T -- "$tmp" "$bin_dir/aegis" || fail 'Installation refused; destination may already exist.'
printf '%s\n' 'Installed offline aegis CLI. No service was started or PATH changed.'
}

# ---- system service mode ----

svc=security-goblin
tmp=''
staged=''
cleanup() {
	[[ -z $tmp ]] || rm -f -- "$tmp"
	[[ -z $staged ]] || rm -f -- "$staged"
}

# real_dir DIR: an existing directory, not a symlink, with no symlink or dot
# components, owned by the installing user (root).
real_dir() {
	[[ -d $1 && ! -L $1 && -O $1 ]] || fail "$1 must be an existing directory owned by root, not a symlink."
	[[ $(cd -- "$1" && pwd -P) == "$1" ]] || fail "$1 must not contain symlink or dot components."
}

# absent PATH: nothing (not even a dangling symlink) is at PATH.
absent() { [[ ! -e $1 && ! -L $1 ]]; }

# plain_file PATH: a regular file that is not a symlink.
plain_file() { [[ -f $1 && ! -L $1 ]]; }

# publish SRC_TMP DEST: exact-target hard link, then drop the temporary name.
# Refuses when anything appeared at DEST in the meantime.
publish() {
	ln -T -- "$1" "$2" || fail "Refused to create $2; something already exists there."
	rm -f -- "$1"
	tmp=''
}

# stage_artifact SOURCE SHA DIR: copy into a private temporary file in DIR,
# then check the checksum and ELF magic. Sets tmp.
stage_artifact() {
	tmp=$(mktemp "$3/.aegis-install.XXXXXXXX")
	cat -- "$1" > "$tmp"
	local actual
	actual=$(sha256sum -- "$tmp")
	actual=${actual%% *}
	[[ $actual == "$2" ]] || fail 'Artifact checksum mismatch.'
	local magic
	magic=$(od -An -tx1 -N4 -- "$tmp" | tr -d ' \n')
	[[ $magic == 7f454c46 ]] || fail 'Artifact must be a Linux ELF binary.'
	chmod 0755 "$tmp"
}

# svc_ids: "uid:gid" of the service account from ROOT/etc/passwd, or "".
svc_ids() {
	[[ -f $root/etc/passwd ]] || return 0
	awk -F: -v u="$svc" '$1 == u { print $3 ":" $4; exit }' "$root/etc/passwd"
}

run_systemctl() {
	if [[ -n $root ]]; then
		systemctl --root="$root" "$@"
	else
		systemctl "$@"
	fi
}

env_template='# Security Goblin settings, read by systemd when the service starts.
# Restart after a change: systemctl restart security-goblin
#
# Web UI and HTTP ingest listener. Keep it on loopback and put a TLS reverse
# proxy in front, or bind a LAN address you trust:
# AEGIS_LISTEN=127.0.0.1:8743
#
# Reverse proxies whose X-Forwarded-* headers are trusted (addresses or CIDR):
# AEGIS_TRUSTED_PROXIES=192.0.2.5
#
# Allow sign-in over plain HTTP from other machines. Only on a network you trust:
# AEGIS_ALLOW_HTTP=1
#
# Syslog intake, on unprivileged port 5514 for UDP and TCP. Messages are
# accepted only from addresses an enabled source in Settings > Sources
# allows; everything else is refused and counted. UDP and plain TCP are not
# encrypted, and UDP sender addresses can be forged. To turn a listener off,
# put a # in front of its line. To listen only on one address, use it as the
# host (for example 192.0.2.10:5514).
AEGIS_SYSLOG_UDP=:5514
AEGIS_SYSLOG_TCP=:5514
#
# Syslog over TLS needs a certificate the service user can read: either
# AEGIS_TLS_CERT_FILE/AEGIS_TLS_KEY_FILE (the web certificate) or these:
# AEGIS_SYSLOG_TLS=:6514
# AEGIS_SYSLOG_TLS_CERT_FILE=/etc/security-goblin/syslog.crt
# AEGIS_SYSLOG_TLS_KEY_FILE=/etc/security-goblin/syslog.key
'

lxc_dropin='# Written by install-linux.sh --system in an LXC container.
# LoadCredential and the sandboxing are often blanked by drop-ins the
# container host injects, so the service reads its master key from this
# file instead. The file is owned by the service user, mode 0400. Anyone who
# can run code as that user can read the key. See docs/operations.md.
[Service]
Environment=AEGIS_MASTER_KEY_FILE=/etc/security-goblin/master.key
'

lowports_dropin='# Written by install-linux.sh --system --low-ports.
# Lets the service listen on ports below 1024 (for example syslog 514).
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
'

system_main() {
	local mode=$1
	shift
	local low_ports=0 purge=0 force_lxc=0
	root=''
	while [[ $# -gt 0 && $1 == --* ]]; do
		case $1 in
		--low-ports) [[ $mode == --system ]] || fail '--low-ports only applies to --system.'; low_ports=1 ;;
		--lxc) [[ $mode == --system ]] || fail '--lxc only applies to --system.'; force_lxc=1 ;;
		--purge) [[ $mode == --system-uninstall ]] || fail '--purge only applies to --system-uninstall.'; purge=1 ;;
		--root)
			[[ $# -ge 2 ]] || fail '--root needs a directory.'
			root=${2%/}
			[[ $root == /* && -n $root ]] || fail '--root must be an absolute directory other than /.'
			real_dir "$root"
			shift ;;
		--) shift; break ;;
		*) fail "Unknown option $1." ;;
		esac
		shift
	done
	case $mode in
	--system | --system-upgrade) [[ $# == 2 ]] || fail "Usage: install-linux.sh $mode [options] ARTIFACT EXPECTED_SHA256" ;;
	--system-uninstall) [[ $# == 0 ]] || fail 'Usage: install-linux.sh --system-uninstall [--purge] [--root DIR]' ;;
	*) fail "Unknown mode $mode." ;;
	esac

	[[ $(uname -s) == Linux ]] || fail 'Linux is required.'
	[[ $(id -u) == 0 ]] || fail 'System mode must run as root (for example with sudo).'
	if [[ $mode != --system-uninstall ]]; then
		# Checked before anything changes: without systemd the install used to
		# stop half done at "systemctl: command not found".
		command -v systemctl >/dev/null ||
			fail 'systemctl is required: system mode installs a systemd service. Without systemd, use the container image. Nothing was changed.'
		[[ -n $root || -d /run/systemd/system ]] ||
			fail 'systemd is not running on this machine (no /run/systemd/system): system mode installs a systemd service. Without systemd, use the container image. Nothing was changed.'
	fi
	umask 022
	trap cleanup EXIT

	bin_dir=$root/usr/local/bin
	bin=$bin_dir/aegis
	unit_dir=$root/etc/systemd/system
	unit=$unit_dir/$svc.service
	dropin_dir=$unit_dir/$svc.service.d
	dropin=$dropin_dir/10-low-ports.conf
	lxc_conf=$dropin_dir/20-lxc-master-key.conf
	etc=$root/etc/$svc
	key=$etc/master.key
	envfile=$etc/aegis.env
	data=$root/var/lib/$svc
	script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
	unit_src=$script_dir/$svc.service

	case $mode in
	--system) system_install "$1" "$2" "$low_ports" "$force_lxc" ;;
	--system-upgrade) system_upgrade "$1" "$2" ;;
	--system-uninstall) system_uninstall "$purge" ;;
	esac
}

# in_lxc: true inside an LXC container. Without --root it asks
# systemd-detect-virt -c, then reads /run/systemd/container; with --root it
# only reads ROOT/run/systemd/container (the host's own virtualization says
# nothing about an image being built).
in_lxc() {
	local v='' marker=$root/run/systemd/container
	if [[ -z $root ]] && command -v systemd-detect-virt >/dev/null; then
		v=$(systemd-detect-virt -c 2>/dev/null || true)
	fi
	if [[ -z $v || $v == none ]] && plain_file "$marker"; then
		v=$(head -c 64 -- "$marker" | tr -d '\n')
	fi
	case $v in
	lxc | lxc-libvirt) return 0 ;;
	esac
	return 1
}

# file_owner_mode PATH: prints "UID MODE" (MODE in octal, permission bits
# only), with GNU stat, else BSD stat.
file_owner_mode() {
	stat -c '%u %a' -- "$1" 2>/dev/null || stat -f '%u %Lp' -- "$1" 2>/dev/null
}

# check_root_key PATH: refuses a master key that is not owned by root with
# mode 0400 or 0600. Nothing is changed: a key that was readable by others
# may already be copied, so the operator decides whether to fix or replace it.
check_root_key() {
	local om uid mode
	om=$(file_owner_mode "$1") || fail "Could not read the owner and mode of $1."
	uid=${om%% *}
	mode=${om##* }
	if [[ $uid != 0 || ( $mode != 400 && $mode != 600 ) ]]; then
		fail "$1 exists but is not private (owner uid $uid, mode $mode; it must be owned by root with mode 0400 or 0600).
If anyone else may have read it, treat the secrets sealed with it as exposed. To keep it, run:
  chown root:root $1 && chmod 0400 $1
then run the installer again. Nothing was changed."
	fi
}

# check_lxc_key PATH: the LXC fallback hands an existing key to the service
# user, so it must not have been readable by anyone else before: owned by
# root or by the service user, mode 0400 or 0600. Nothing is changed when
# it is refused.
check_lxc_key() {
	local om uid mode ids svc_uid=''
	om=$(file_owner_mode "$1") || fail "Could not read the owner and mode of $1."
	uid=${om%% *}
	mode=${om##* }
	ids=$(svc_ids)
	[[ -z $ids ]] || svc_uid=${ids%%:*}
	if [[ ( $uid != 0 && $uid != "$svc_uid" ) || ( $mode != 400 && $mode != 600 ) ]]; then
		fail "$1 exists but is not private (owner uid $uid, mode $mode; it must be owned by root or the $svc user with mode 0400 or 0600).
If anyone else may have read it, treat the secrets sealed with it as exposed. To keep it, run:
  chown root:root $1 && chmod 0400 $1
then run the installer again (the LXC fallback then gives it to the $svc user). Nothing was changed."
	fi
}

# check_etc_dir DIR: refuses a settings directory that group or other users
# can write to: they could replace the master key or the settings file.
check_etc_dir() {
	local om mode
	om=$(file_owner_mode "$1") || fail "Could not read the owner and mode of $1."
	mode=${om##* }
	[[ $mode =~ ^[0-7]{1,4}$ ]] || fail "Could not read the mode of $1."
	if (( 8#$mode & 8#022 )); then
		fail "$1 is writable by group or other users (mode $mode), who could replace the master key or the settings file.
Check its contents, then run:
  chmod go-w $1
and run the installer again. Nothing was changed."
	fi
}

# check_env_file PATH: an existing settings file is kept only when it is
# owned by root and not writable by group or other users. systemd reads it
# as root into the service's environment, so whoever can change it decides
# the listeners, plain HTTP, trusted proxies and the master key path.
# Nothing is changed when it is refused.
check_env_file() {
	local om uid mode
	om=$(file_owner_mode "$1") || fail "Could not read the owner and mode of $1."
	uid=${om%% *}
	mode=${om##* }
	[[ $mode =~ ^[0-7]{1,4}$ ]] || fail "Could not read the mode of $1."
	if [[ $uid != 0 ]] || (( 8#$mode & 8#022 )); then
		fail "$1 is not safe to keep (owner uid $uid, mode $mode; it must be owned by root and not writable by group or other users).
systemd reads it into the service's environment, so whoever can change it controls the listeners, plain HTTP, trusted proxies and the master key path.
Check its contents, then run:
  chown root:root $1 && chmod 0600 $1
and run the installer again. Nothing was changed."
	fi
}

# syslog_note PATH: a hint when the settings file turns on no syslog
# listener (files from earlier versions had none).
syslog_note() {
	if ! grep -Eq '^[[:space:]]*AEGIS_SYSLOG_(UDP|TCP|TLS)=[^[:space:]]' -- "$1" 2>/dev/null; then
		printf '%s\n' "Note: $1 turns on no syslog listener, so syslog sources cannot receive anything." \
			"      Add AEGIS_SYSLOG_UDP=:5514 and AEGIS_SYSLOG_TCP=:5514 to it (see docs/configuration.md), then restart the service."
	fi
}

preflight_artifact() {
	[[ $2 =~ ^[0-9a-f]{64}$ ]] || fail 'Expected SHA256 must be 64 lowercase hex characters.'
	plain_file "$1" || fail 'Artifact must be a regular, non-symlink file.'
	command -v sha256sum >/dev/null || fail 'sha256sum is required.'
	plain_file "$unit_src" || fail "The unit file $unit_src is missing: keep install-linux.sh next to security-goblin.service (the packaging directory of a checkout or release)."
}

system_install() {
	local source_file=$1 expected=$2 low_ports=$3 lxc=$4
	preflight_artifact "$source_file" "$expected"
	real_dir "$bin_dir"
	real_dir "$unit_dir"
	real_dir "$root/etc"
	real_dir "$root/var/lib"
	absent "$bin" || fail "$bin already exists; use --system-upgrade."
	absent "$unit" || fail "$unit already exists; use --system-upgrade."
	if [[ $low_ports == 1 ]]; then
		absent "$dropin" || fail "$dropin already exists."
		absent "$dropin_dir" || real_dir "$dropin_dir"
	fi
	if ! absent "$etc"; then
		real_dir "$etc"
		check_etc_dir "$etc"
	fi
	absent "$key" || plain_file "$key" || fail "$key must be a regular file, not a symlink."
	if ! absent "$envfile"; then
		plain_file "$envfile" || fail "$envfile must be a regular file, not a symlink."
		check_env_file "$envfile"
	fi
	if ! absent "$data"; then
		[[ -d $data && ! -L $data ]] || fail "$data must be a directory, not a symlink."
	fi
	if [[ $lxc == 1 ]] || in_lxc; then
		lxc=1
		absent "$lxc_conf" || fail "$lxc_conf already exists."
		absent "$dropin_dir" || real_dir "$dropin_dir"
	fi
	# An existing key is kept only when it is as private as a new one: owned
	# by root, mode 0400 or 0600 (the service gets it through LoadCredential).
	# The LXC fallback hands the key to the service user below instead, so
	# there it may also already belong to that user.
	if ! absent "$key"; then
		if [[ $lxc == 1 ]]; then
			check_lxc_key "$key"
		else
			check_root_key "$key"
		fi
	fi

	# Check the artifact before anything changes: a private copy next to its
	# destination (removed on any failure), checksum and ELF magic.
	stage_artifact "$source_file" "$expected" "$bin_dir"
	staged=$tmp
	tmp=''

	# Service account: a system user with no login shell and no home files.
	local ids
	ids=$(svc_ids)
	if [[ -z $ids ]]; then
		useradd ${root:+--root "$root"} --system --user-group --no-create-home \
			--home-dir "/var/lib/$svc" --shell /usr/sbin/nologin --comment 'Security Goblin' "$svc" ||
			fail "Could not create the $svc system user."
		ids=$(svc_ids)
	fi
	[[ $ids =~ ^[0-9]+:[0-9]+$ ]] || fail "Could not read the $svc user's ids."
	[[ ${ids%%:*} != 0 ]] || fail "The $svc user must not have uid 0."

	# Data directory: created 0700 for the service user. An existing one is
	# kept exactly as it is.
	if absent "$data"; then
		mkdir -m 0700 -- "$data"
		chown -- "$ids" "$data"
	fi

	# Settings directory, master key and settings file. Existing files are
	# never overwritten.
	if absent "$etc"; then
		mkdir -m 0755 -- "$etc"
	fi
	if absent "$key"; then
		umask 077
		tmp=$(mktemp "$etc/.master-key.XXXXXXXX")
		od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$tmp"
		grep -Eqx '[0-9a-f]{64}' "$tmp" || fail 'Could not generate the master key.'
		chmod 0400 "$tmp"
		publish "$tmp" "$key"
		umask 022
		key_note="Created $key (0400). Back it up apart from $data."
	else
		key_note="Kept the existing $key."
	fi
	local env_note=''
	if absent "$envfile"; then
		umask 077
		tmp=$(mktemp "$etc/.aegis-env.XXXXXXXX")
		printf '%s' "$env_template" > "$tmp"
		chmod 0600 "$tmp"
		publish "$tmp" "$envfile"
		umask 022
	else
		env_note=$(syslog_note "$envfile")
	fi

	# LXC fallback: the service user reads the key file itself.
	local lxc_note=''
	if [[ $lxc == 1 ]]; then
		chown -- "$ids" "$key"
		chmod 0400 "$key"
		lxc_note="WARNING: LXC container. systemd sandboxing and LoadCredential are often
turned off here by drop-ins the container host injects. The master key is
therefore a file owned by the $svc user (0400), named by AEGIS_MASTER_KEY_FILE
in $lxc_conf. Anyone who can run code as $svc can read it, and the service
runs with a reduced sandbox. Prefer a VM where you can. See docs/operations.md."
	fi

	# Binary, unit and optional drop-ins.
	tmp=$staged
	staged=''
	publish "$tmp" "$bin"
	tmp=$(mktemp "$unit_dir/.$svc-unit.XXXXXXXX")
	cat -- "$unit_src" > "$tmp"
	chmod 0644 "$tmp"
	publish "$tmp" "$unit"
	if [[ $low_ports == 1 ]]; then
		absent "$dropin_dir" && mkdir -m 0755 -- "$dropin_dir"
		tmp=$(mktemp "$dropin_dir/.low-ports.XXXXXXXX")
		printf '%s' "$lowports_dropin" > "$tmp"
		chmod 0644 "$tmp"
		publish "$tmp" "$dropin"
	fi
	if [[ $lxc == 1 ]]; then
		absent "$dropin_dir" && mkdir -m 0755 -- "$dropin_dir"
		tmp=$(mktemp "$dropin_dir/.lxc-master-key.XXXXXXXX")
		printf '%s' "$lxc_dropin" > "$tmp"
		chmod 0644 "$tmp"
		publish "$tmp" "$lxc_conf"
	fi

	if [[ -z $root ]]; then
		systemctl daemon-reload
	fi
	run_systemctl enable "$svc.service" || fail 'Installed, but systemctl enable failed.'
	printf '%s\n' "Installed Security Goblin as the $svc service (enabled, not started)." "$key_note" \
		"Settings: $envfile (syslog UDP and TCP on port 5514 unless you change it)" \
		"Start:    systemctl start $svc" \
		"Setup:    sudo env AEGIS_DATA_DIR=/var/lib/$svc /usr/local/bin/aegis setup-code   (the code is not in the log)" \
		"Check:    sudo systemd-run --quiet --pipe --wait --collect -p User=$svc -p Group=$svc -p EnvironmentFile=-/etc/$svc/aegis.env -E AEGIS_DATA_DIR=/var/lib/$svc /usr/local/bin/aegis healthcheck --detection"
	if [[ -n $env_note ]]; then
		printf '%s\n' "$env_note"
	fi
	if [[ -n $lxc_note ]]; then
		printf '%s\n' "$lxc_note" >&2
	fi
}

system_upgrade() {
	local source_file=$1 expected=$2
	preflight_artifact "$source_file" "$expected"
	real_dir "$bin_dir"
	real_dir "$unit_dir"
	plain_file "$bin" || fail "$bin is not installed (or is not a regular file); use --system."
	plain_file "$unit" || fail "$unit is not installed (or is not a regular file); use --system."
	absent "$bin.previous" || plain_file "$bin.previous" || fail "$bin.previous must be a regular file."
	if ! absent "$envfile"; then
		plain_file "$envfile" || fail "$envfile must be a regular file, not a symlink."
		check_env_file "$envfile"
	fi

	stage_artifact "$source_file" "$expected" "$bin_dir"
	# Keep the running version for rollback, then replace in one rename.
	rm -f -- "$bin.previous"
	ln -T -- "$bin" "$bin.previous" || fail "Could not keep $bin.previous; nothing replaced."
	mv -T -f -- "$tmp" "$bin" || fail "Could not replace $bin."
	tmp=''
	if ! cmp -s -- "$unit_src" "$unit"; then
		tmp=$(mktemp "$unit_dir/.$svc-unit.XXXXXXXX")
		cat -- "$unit_src" > "$tmp"
		chmod 0644 "$tmp"
		mv -T -f -- "$tmp" "$unit" || fail "Could not replace $unit."
		tmp=''
	fi
	if [[ -z $root ]]; then
		systemctl daemon-reload
		systemctl try-restart "$svc.service" || fail 'Upgraded, but the service did not restart; check journalctl -u security-goblin.'
	fi
	printf '%s\n' "Upgraded $bin. The previous binary is $bin.previous." \
		"Roll back: mv -T -f $bin.previous $bin && systemctl restart $svc"
	if plain_file "$envfile"; then
		syslog_note "$envfile"
	fi
}

# sd_live: systemctl exists and systemd runs this machine.
sd_live() { command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; }

system_uninstall() {
	local purge=$1
	if [[ -z $root ]]; then
		if sd_live; then
			systemctl disable --now "$svc.service" 2>/dev/null || true
		fi
	else
		run_systemctl disable "$svc.service" 2>/dev/null || true
	fi
	local p
	for p in "$unit" "$dropin" "$lxc_conf" "$bin" "$bin.previous"; do
		if [[ -L $p || -f $p ]]; then
			rm -f -- "$p"
		fi
	done
	[[ -d $dropin_dir && ! -L $dropin_dir ]] && rmdir -- "$dropin_dir" 2>/dev/null || true
	if [[ -z $root ]] && sd_live; then
		systemctl daemon-reload
	fi
	if [[ $purge != 1 ]]; then
		printf '%s\n' "Removed the $svc service and binary." \
			"Kept: $data (data), $etc (master key and settings), the $svc user." \
			"To delete them too, run again with --purge. That cannot be undone."
		return 0
	fi
	for p in "$data" "$etc"; do
		if [[ -L $p ]]; then
			rm -f -- "$p"
		elif [[ -e $p ]]; then
			rm -rf -- "$p"
		fi
	done
	if [[ -n $(svc_ids) ]]; then
		userdel ${root:+--root "$root"} "$svc" || fail "Could not remove the $svc user."
	fi
	printf '%s\n' "Removed the $svc service, binary, data ($data), master key and settings ($etc) and user."
}

case ${1:-} in
--system | --system-upgrade | --system-uninstall) system_main "$@" ;;
*) user_main "$@" ;;
esac
