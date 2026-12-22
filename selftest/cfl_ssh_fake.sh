#!/bin/sh
#
# A fake for ssh and the hooks of samba.tests.cluster, driving the nodes
# of the cfl_upgrade environment instead of real machines, so that the
# cluster tests can run in selftest:
#
#   cfl_ssh_fake.sh ssh [-o option]... <user>@<node> <command>
#   cfl_ssh_fake.sh upgrade-packages <node> <stable|new>
#   cfl_ssh_fake.sh start-services <node> <ctdb|samba>
#   cfl_ssh_fake.sh stop-services <node> <ctdb|samba>
#   cfl_ssh_fake.sh reset-hook <node> <node> <node>
#
# <node> is a server name of the cluster, CTDB_SERVER_NAME_NODE<idx>.
# "ssh" runs the command here, with the tools of the build the node runs
# first in $PATH, see "tool" below. The paths of the node are those the
# environment exports for the tests, with {NODEID} as the node's index.
#
# The environment of the cfl_upgrade testenv is needed:
# SAMBA_CLUSTER_FAKE_PREFIX, CTDB_SERVER_NAME_NODE<idx>,
# SAMBA_CLUSTER_FAKE_NEW_BINDIR,
# SAMBA_CLUSTER_FAKE_SRCDIR and, for a stable build,
# SELFTEST_LATEST_STABLE_BINDIR.
#

self=$(readlink -f "$0")
prefix="${SAMBA_CLUSTER_FAKE_PREFIX:?not in the cfl_upgrade environment}"
timeout=90

die()
{
	echo "cfl_ssh_fake: $*" >&2
	exit 1
}

node_index()
{
	_host="${1#*@}"
	_name=
	for _i in 0 1 2; do
		eval "_name=\${CTDB_SERVER_NAME_NODE$_i}"
		if [ "$_name" = "$_host" ]; then
			echo "$_i"
			return 0
		fi
	done
	die "unknown node '$_host'"
}

node_bindir()
{
	cat "$prefix/node.$1/respawn/bindir" || die "no bindir for node $1"
}

#
# What the node's processes run with, as its daemons, see
# setup_clustered_samba() in selftest/target/Samba3.pm.
#
node_env()
{
	_idx="$1"
	_node="$prefix/node.$_idx"
	_bindir=$(node_bindir "$_idx")

	#
	# The tests log in as root, so everything runs as root, not only
	# the Samba tools. UID_WRAPPER_ROOT is passed on to every process,
	# unlike UID_WRAPPER_INITIAL_[RE]UID, which uid_wrapper consumes when
	# a process starts.
	#
	UID_WRAPPER_ROOT=1
	SELFTEST_WINBINDD_SOCKET_DIR="$_node/wbsock"
	CTDB_BASE="$_node"
	CTDB_SOCKET="$_node/run/ctdbd.socket"
	# The tests drop these, as they must not reach a real login.
	KRB5_CONFIG="$prefix/lib/krb5.conf"
	export UID_WRAPPER_ROOT
	export SELFTEST_WINBINDD_SOCKET_DIR CTDB_BASE CTDB_SOCKET KRB5_CONFIG
	unset KRB5CCNAME

	# Without the QUIC wrapper, like the node's daemons, it breaks the
	# stable build's binaries, see setup_clustered_samba().
	LD_PRELOAD=$(echo "${LD_PRELOAD:-}" | tr ':' '\n' |
		grep -v '/libquic-ko-wrapper\.so$' | paste -sd: -)
	export LD_PRELOAD
	unset QUIC_KO_WRAPPER

	if [ -n "${NSS_WRAPPER_MODULE_SO_PATH:-}" ]; then
		NSS_WRAPPER_MODULE_SO_PATH="$_bindir/plugins/libnss_wrapper_winbind.so.2"
		export NSS_WRAPPER_MODULE_SO_PATH
	fi
}

#
# The wrappers in front of $PATH on a node: each one execs "tool".
#
node_path()
{
	_idx="$1"
	_dir="$prefix/cfl_ssh_fake/bin.$_idx"
	if [ ! -d "$_dir" ]; then
		mkdir -p "$_dir.tmp.$$" || die "mkdir $_dir"
		for _t in net smbcontrol smbstatus smbd nmbd winbindd \
			  samba-dcerpcd wbinfo ctdb testparm; do
			printf '#!/bin/sh\nexec "%s" tool %s %s "$@"\n' \
				"$self" "$_idx" "$_t" >"$_dir.tmp.$$/$_t"
			chmod 0755 "$_dir.tmp.$$/$_t"
		done
		mv "$_dir.tmp.$$" "$_dir" 2>/dev/null || rm -rf "$_dir.tmp.$$"
	fi
	echo "$_dir"
}

#
# A configuration with nothing but the directories of node $1, from its
# smb.conf.
#
node_defaults()
{
	_file="$prefix/cfl_ssh_fake/defaults.$1.conf"
	if [ ! -e "$_file" ]; then
		{
			echo "[global]"
			grep -E '^[[:space:]]*(private dir|binddns dir|pid directory|lock directory|state directory|cache directory|ncalrpc dir|winbindd socket directory|nmbd:socket dir)[[:space:]]*=' \
				"$prefix/node.$1/lib/server.conf"
		} >"$_file.$$" && mv "$_file.$$" "$_file"
	fi
	echo "$_file"
}

cmd_ssh()
{
	while [ $# -gt 0 ]; do
		case "$1" in
		-o) shift 2 ;;
		-*) shift ;;
		*) break ;;
		esac
	done
	[ $# -eq 2 ] || die "usage: ssh [-o option]... <user>@<node> <command>"

	idx=$(node_index "$1") || exit 1
	node_env "$idx"
	PATH="$(node_path "$idx"):$PATH"
	export PATH
	exec sh -c "$2"
}

cmd_tool()
{
	idx="$1"
	name="$2"
	shift 2
	node="$prefix/node.$idx"
	bindir=$(node_bindir "$idx")
	conf="$node/lib/server.conf"

	if [ "$name" = "testparm" ]; then
		# It takes the configuration file as an argument, and its -s
		# means something else.
		exec "$bindir/$name" "$@" "$conf"
	fi

	#
	# --configfile=/dev/null means the defaults built into the binary.
	# On a real node those directories exist, those of a build tree do
	# not, so it gets a configuration with only the node's directories.
	#
	_given=no
	_n=$#
	while [ "$_n" -gt 0 ]; do
		_a="$1"
		shift
		_n=$((_n - 1))
		case "$_a" in
		--configfile=/dev/null)
			_a="--configfile=$(node_defaults "$idx")"
			_given=yes
			;;
		--configfile=*|-s|--configfile)
			_given=yes
			;;
		esac
		set -- "$@" "$_a"
	done
	if [ "$_given" = "yes" ]; then
		exec "$bindir/$name" "$@"
	fi

	case "$name" in
	smbd)
		if [ "$*" = "-b" ]; then
			#
			# The paths built into the binary are those of the
			# build tree; the node's come from its smb.conf.
			#
			"$bindir/smbd" -b | sed \
				-e "s|^\( *CONFIGFILE: \).*|\1$conf|" \
				-e "s|^\( *STATEDIR: \).*|\1$node/lockdir|"
			exit $?
		fi
		exec "$bindir/$name" "--configfile=$conf" "$@"
		;;
	net|smbcontrol|smbstatus|nmbd|winbindd|samba-dcerpcd)
		exec "$bindir/$name" "--configfile=$conf" "$@"
		;;

	*)
		exec "$bindir/$name" "$@"
		;;
	esac
}

cmd_upgrade_packages()
{
	[ $# -eq 2 ] || die "usage: upgrade-packages <node> <stable|new>"
	idx=$(node_index "$1") || exit 1
	new="${SAMBA_CLUSTER_FAKE_NEW_BINDIR:?}"
	case "$2" in
	new) bindir="$new" ;;
	stable) bindir="${SELFTEST_LATEST_STABLE_BINDIR:-$new}" ;;
	*) die "unknown build '$2'" ;;
	esac
	bindir=$(readlink -f "$bindir")
	[ -x "$bindir/smbd" ] && [ -x "$bindir/ctdbd" ] ||
		die "'$bindir' has no smbd or no ctdbd"
	echo "$bindir" >"$prefix/node.$idx/respawn/bindir"
}

ctdbd_running()
{
	_pidfile="$prefix/node.$1/run/ctdbd.pid"
	[ -e "$_pidfile" ] || return 1
	_p=$(cat "$_pidfile" 2>/dev/null) || return 1
	[ -n "$_p" ] || return 1
	kill -0 "$_p" 2>/dev/null
}

cmd_services()
{
	action="$1"
	shift
	[ $# -eq 2 ] || die "usage: $action-services <node> <ctdb|samba>"
	idx=$(node_index "$1") || exit 1
	bindir=$(node_bindir "$idx")
	node_env "$idx"

	case "$2" in
	samba)
		exec "$prefix/node_samba.sh" "$action" "$idx"
		;;
	ctdb)
		;;
	*)
		die "unknown services '$2'"
		;;
	esac

	#
	# local_daemons.sh works CTDB_SOCKET and CTDB_BASE out for itself,
	# and finds its helpers from the tree it runs in.
	#
	unset CTDB_SOCKET CTDB_BASE
	cd "${SAMBA_CLUSTER_FAKE_SRCDIR:?}" || exit 1
	local_daemons="$SAMBA_CLUSTER_FAKE_SRCDIR/ctdb/tests/local_daemons.sh"

	case "$action" in
	stop)
		ctdbd_running "$idx" || exit 0
		CTDB="$bindir/ctdb" "$local_daemons" "$prefix" stop "$idx" ||
			exit 1
		t="$timeout"
		while ctdbd_running "$idx"; do
			[ "$t" -gt 0 ] || die "ctdbd on node $idx did not go away"
			sleep 1
			t=$((t - 1))
		done
		;;
	start)
		ctdbd_running "$idx" && exit 0
		#
		# From /dev/null, deliberately: ctdbd in test mode exits when
		# its stdin closes, and the end of selftest's pipe is not
		# reachable from here. setup_stdin_handler() only watches a
		# pipe, so ctdbd stays up until it is told to stop, and
		# teardown_env_ctdb() tells it.
		#
		# A ctdbd of another build than the one under test runs
		# without MALLOC_PERTURB_, see check_or_start_ctdb() in
		# selftest/target/Samba3.pm.
		if [ "$(readlink -f "$bindir")" != \
		     "$(readlink -f "${SAMBA_CLUSTER_FAKE_NEW_BINDIR:?}")" ]; then
			MALLOC_PERTURB_=0
			export MALLOC_PERTURB_
		fi
		CTDBD="$bindir/ctdbd" CTDB="$bindir/ctdb" \
			"$local_daemons" "$prefix" start "$idx" </dev/null
		;;
	esac
}

#
# The resetting a site does, see SAMBA_CLUSTER_RESET_HOOK in
# samba.tests.cluster, through "ssh" like a real hook: wipe
# the persistent databases of every node and install the configuration
# the tests need, here the smb.conf cfl_upgrade wrote for the node,
# cfl_node_conf() in selftest/target/Samba3.pm. ctdb already allows mixed
# versions in a cluster of two builds, see setup_clustered_samba().
#
cmd_reset_hook()
{
	[ $# -ge 1 ] || die "usage: reset-hook <node>..."
	_conf_dir="${SAMBA_CLUSTER_FAKE_CONF_DIR:?}"
	for _host in "$@"; do
		_i=$(node_index "$_host") || exit 1
		_node="$prefix/node.$_i"
		"$self" ssh "root@$_host" "
			rm -f '$_node/db/persistent/'*.tdb.* &&
			cp '$_conf_dir/node$_i/smb.conf' '$_node/lib/server.conf'" ||
			die "could not reset node $_i"
	done
	"$self" ssh "root@$1" "
		mkdir -p '$prefix/shared' && chmod 0777 '$prefix/shared'" ||
		die "could not create the share"
}

action="$1"
[ -n "$action" ] || die "usage: $0 ssh|upgrade-packages|start-services|stop-services ..."
shift

case "$action" in
ssh) cmd_ssh "$@" ;;
tool) cmd_tool "$@" ;;
upgrade-packages) cmd_upgrade_packages "$@" ;;
start-services) cmd_services start "$@" ;;
stop-services) cmd_services stop "$@" ;;
reset-hook) cmd_reset_hook "$@" ;;
*) die "unknown action '$action'" ;;
esac
