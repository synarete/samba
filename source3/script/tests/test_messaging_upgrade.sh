#!/usr/bin/env bash
#
# Test that a cluster can be upgraded from legacy messaging format (cluster
# level 1.0, the message formats of Samba 4.25) to NDR-based messaging
# (level 2.0) without interrupting SMB service.
#
# The clusteredmember_msg_upgrade environment starts all three nodes with
# cluster_level.tdb pre-seeded to level 1.0 so that smbd operates in
# legacy mode. The test then does:
#
#  Step 1 (level 1.0):
#   - verifies the cluster starts at level 1.0 (abort otherwise),
#   - verifies that all three nodes serve SMB traffic, including file I/O
#     (put/get/rm),
#   - verifies that legacy (non-NDR) messages work, including the notify
#     messages.
#  Step 2:
#   - runs "net clusterlevel upgrade --apply" to raise the level to 2.0,
#   - verifies the new level is reported by "net clusterlevel show".
#  Step 3 (level 2.0):
#   - verifies that the new NDR messages work, including the notify
#     messages,
#   - verifies that all three nodes still serve SMB traffic, including file
#     I/O (put/get/rm), after the upgrade.
#
# Note: MSG_SMB_NOTIFY / MSG_SMB_NOTIFY_V1 have no production sender or
# receiver and are covered only by unit tests (bin/test_ndr_messaging).
#
# Expected arguments:
#   $1  CONF   - --configfile=... for node 0 (used by net/smbcontrol)
#   $2  NODE0  - hostname/IP for node 0
#   $3  NODE1  - hostname/IP for node 1
#   $4  NODE2  - hostname/IP for node 2
#   $5  SHARE  - share to connect to

if [ $# -lt 5 ]; then
	echo "Usage: $0 CONF NODE0 NODE1 NODE2 SHARE" >&2
	exit 1
fi

CONF=$1
NODE0=$2
NODE1=$3
NODE2=$4
SHARE=$5

SMBCLIENT="$BINDIR/smbclient"
SMBCONTROL="$BINDIR/smbcontrol"
SMBSTATUS="$BINDIR/smbstatus"
SMBTORTURE="$BINDIR/smbtorture"
NET="$BINDIR/net"

CREDS="-U${DC_USERNAME}%${DC_PASSWORD}"

# Share used by smbtorture's persistent handle test (continuous
# availability).
CA_SHARE="ca_so"

# A share name which does not exist, so that sending it in close-share and
# close-denied-share does not tear down the connections used by the test.
NO_SUCH_SHARE="msg_upgrade_no_such_share"

# An address from the TEST-NET-1 range (RFC 5737), so that kill-client-ip
# does not disconnect any client used by the test.
TEST_NET_1_IP="192.0.2.1"

incdir=$(dirname "$0")/../../../testprogs/blackbox
. "$incdir/subunit.sh"

failed=0

cd "$SELFTEST_TMPDIR" || exit 1

# Command prefix to run a command with uid_wrapper posing as root (ruid=0,
# euid=0).
#
# This is deliberately not a shell function: when a function is run in the
# background, $! is the pid of the subshell running it rather than the pid of
# the command, so killing it would leave the command itself running.  With a
# prefix, the command is exec'ed directly and $! is its own pid.
AS_ROOT=(env UID_WRAPPER_INITIAL_RUID=0 UID_WRAPPER_INITIAL_EUID=0)

# Report the result of a test in the subunit format.
#   $1  test name
#   $2  exit status of the test (0 means pass)
#   $3  output to show if the test failed
subunit_report()
{
	local name="$1"
	local st="$2"
	local out="$3"

	if [ "$st" -eq 0 ]; then
		subunit_pass_test "$name"
		return 0
	fi
	printf '%s\n' "$out" | subunit_fail_test "$name"
	return 1
}

# Run a test function as "<func> <test name> [args...]" and count it as
# failed if it fails.
run_test()
{
	local func="$1"
	shift

	"$func" "$@" || failed=$((failed + 1))
}

# Run a test function which exercises a specific message, with a test name
# built from the current phase (see run_messaging_tests):
#
#   "<STEP>: <description> (<MSG_KIND> <messages> at level <LEVEL>)"
#
#   $1  test description
#   $2  name(s) of the message(s) exercised, separated by "/".  The phase's
#       version suffix is appended to each of them.
#   $3  test function, called as "<func> <test name> [args...]"
#   $4+ additional arguments to the test function
run_msg_test()
{
	local desc="$1"
	local msgs="$2"
	local func="$3"
	shift 3

	if [ -n "$MSG_SFX" ]; then
		msgs="${msgs//\//${MSG_SFX}/}${MSG_SFX}"
	fi

	run_test "$func" \
		"$STEP: $desc ($MSG_KIND $msgs at level $LEVEL)" "$@"
}

# Run smbclient ls against one node and check it succeeds.
smbclient_ls()
{
	local name="$1"
	local server="$2"
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$SMBCLIENT" "//$server/$SHARE" "$CREDS" \
		-c ls 2>&1)
	local st=$?

	subunit_report "$name" "$st" "$out"
}

# Write a small file to the share, read it back, compare, and delete it.
# This verifies actual file I/O (write + read) works on the given node.
smbclient_put_get_rm()
{
	local name="$1"
	local server="$2"
	subunit_start_test "$name"

	local src="msg_upgrade_io_$$.tmp"
	local dst="${src}.got"
	echo "messaging upgrade I/O test" >"$src"

	local out
	out=$("${AS_ROOT[@]}" "$SMBCLIENT" "//$server/$SHARE" "$CREDS" \
		-c "put $src $src; get $src $dst; rm $src" 2>&1)
	local st=$?

	if [ $st -eq 0 ] && ! diff -q "$src" "$dst" >/dev/null 2>&1; then
		out="$out
Content of $dst differs from $src"
		st=1
	fi
	rm -f "$src" "$dst"

	subunit_report "$name" "$st" "$out"
}

# Run "smbcontrol <args>" and check it succeeds.  Used for messages which
# do not produce a reply (fire-and-forget); success means the message was
# dispatched without error.
#   $1  test name
#   $2+ arguments to smbcontrol (destination and command)
smbcontrol_ok()
{
	local name="$1"
	shift
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$SMBCONTROL" "$CONF" "$@" 2>&1)
	local st=$?

	subunit_report "$name" "$st" "$out"
}

# Run "smbcontrol <args>" and check it succeeds and that at least one line of
# its output matches an (extended) regular expression.  Used for messages
# which are expected to get a reply.
#   $1  test name
#   $2  regular expression the output is matched against
#   $3+ arguments to smbcontrol (destination and command)
smbcontrol_reply()
{
	local name="$1"
	local pattern="$2"
	shift 2
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$SMBCONTROL" "$CONF" "$@" 2>&1)
	local st=$?

	if [ $st -eq 0 ] && ! printf '%s\n' "$out" | grep -qE "$pattern"; then
		out="Unexpected reply (expected '$pattern'): $out"
		st=1
	fi

	subunit_report "$name" "$st" "$out"
}

# Query current debug level from all smbd processes and assert every process
# reports the expected level.
smbcontrol_debuglevel()
{
	local name="$1"
	local expected_level="$2"
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$SMBCONTROL" "$CONF" smbd debuglevel 2>&1)
	local st=$?

	if [ $st -ne 0 ]; then
		subunit_report "$name" "$st" "$out"
		return 1
	fi

	if ! echo "$out" | grep -qE '^PID '; then
		subunit_report "$name" 1 "No PID replies received: $out"
		return 1
	fi

	local bad
	bad=$(echo "$out" | grep -E '^PID ' | grep -vE "^PID [0-9:]+: all:${expected_level}(\$|[[:space:]])")
	if [ -n "$bad" ]; then
		subunit_report "$name" 1 "Some processes did not have debug level ${expected_level}: $bad"
		return 1
	fi

	subunit_report "$name" 0 "$out"
}

# Check that no node logged messaging errors during the test phase.
check_no_error_logs()
{
	local name="$1"
	subunit_start_test "$name"

	local conf_file="${CONF#--configfile=}"
	local conf_dir
	conf_dir=$(dirname "$conf_file")
	local env_dir
	env_dir=$(dirname "$conf_dir")

	local bad_logs
	bad_logs=$(grep -rnE "(Invalid MSG_|msg_type does not match the cluster level)" "$env_dir" 2>/dev/null)
	if [ -n "$bad_logs" ]; then
		subunit_report "$name" 1 "Found unexpected error in logs: $bad_logs"
		return 1
	fi

	subunit_report "$name" 0 "No invalid message errors found in logs"
}

# Query current profile level from all smbd processes; expects at least one
# reply.  If profiling support was not compiled in, smbcontrol exits non-zero
# with "No replies received" - treat that as a skip rather than a failure.
smbcontrol_profilelevel()
{
	local name="$1"
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$SMBCONTROL" "$CONF" smbd profilelevel 2>&1)
	local st=$?

	if [ $st -ne 0 ] && echo "$out" | grep -qF "No replies received"; then
		echo "profiling not compiled in" | subunit_skip_test "$name"
		return 0
	fi
	if [ $st -eq 0 ] && ! echo "$out" | grep -q .; then
		out="No reply received"
		st=1
	fi

	subunit_report "$name" "$st" "$out"
}

# Send "smbcontrol <pid> pool-usage" to a smbd process.
# Because pool-usage requires a specific PID (it passes an fd) and smbstatus
# only lists processes that have active sessions, we open a background
# smbclient connection to guarantee at least one session exists while we
# query smbstatus AND while smbcontrol sends the message.
smbcontrol_pool_usage()
{
	local name="$1"
	subunit_start_test "$name"

	# Open a persistent smbclient connection in interactive mode via a
	# fifo so that smbstatus sees at least one active session.
	local fifo_in="$SELFTEST_TMPDIR/pool_usage_in_$$"
	rm -f "$fifo_in"
	mkfifo "$fifo_in"

	# smbclient reads commands from $fifo_in; we hold the write end open
	# (fd 9) so it blocks waiting for input and keeps the session alive.
	"${AS_ROOT[@]}" "$SMBCLIENT" "//$NODE0/$SHARE" "$CREDS" \
		<"$fifo_in" >/dev/null 2>&1 &
	local client_pid=$!
	exec 9>"$fifo_in"

	# Give smbd a moment to register the session.
	sleep 1

	# Discover a smbd PID via smbstatus.
	local smbd_pid
	smbd_pid=$("${AS_ROOT[@]}" "$SMBSTATUS" "$CONF" -p 2>/dev/null |
		awk '/^[0-9]/{print $1; exit}')

	local out
	local st
	if [ -z "$smbd_pid" ]; then
		out="Could not find a smbd PID via smbstatus"
		st=1
	else
		# Send pool-usage while the smbclient session is still alive
		# so that smbd is guaranteed to be running when the message
		# arrives.
		out=$("${AS_ROOT[@]}" "$SMBCONTROL" "$CONF" "$smbd_pid" \
			pool-usage 2>&1)
		st=$?
	fi

	# Now close our end of the fifo; smbclient will get EOF and exit.
	exec 9>&-
	wait "$client_pid" 2>/dev/null
	rm -f "$fifo_in"

	subunit_report "$name" "$st" "$out"
}

# Send "net rpc file close <file_id>" to close an open file on a node via
# srvsvc.
net_rpc_file_close()
{
	local name="$1"
	subunit_start_test "$name"

	local testfile="msg_upgrade_close_${RANDOM}_$$.tmp"
	local src="msg_upgrade_src_$$.tmp"
	echo "messaging close file test" >"$src"

	# Upload the test file to the share
	"${AS_ROOT[@]}" "$SMBCLIENT" "//$NODE0/$SHARE" "$CREDS" \
		-c "put $src $testfile" >/dev/null 2>&1
	rm -f "$src"

	# Start background smbclient to open the file and hold it open using
	# !sleep
	printf 'open %s\n!sleep 30\n' "$testfile" |
		"${AS_ROOT[@]}" "$SMBCLIENT" "//$NODE0/$SHARE" "$CREDS" \
			>/dev/null 2>&1 &
	local client_pid=$!

	# Give smbclient a chance to open the file
	sleep 2

	local file_id=""
	local out=""
	local i
	for ((i = 0; i < 10; i++)); do
		out=$("${AS_ROOT[@]}" "$NET" "$CONF" -S "$NODE0" "$CREDS" \
			rpc file 2>&1)
		file_id=$(echo "$out" | awk -v file="$testfile" \
			'index($0, file) {print $1; exit}')
		if [ -n "$file_id" ]; then
			break
		fi
		sleep 0.5
	done

	local st
	if [ -z "$file_id" ]; then
		out="Could not find open file '$testfile' via net rpc file:
$out"
		st=1
	else
		out=$("${AS_ROOT[@]}" "$NET" "$CONF" -S "$NODE0" "$CREDS" \
			rpc file close "$file_id" 2>&1)
		st=$?
	fi

	kill -9 "$client_pid" 2>/dev/null
	wait "$client_pid" 2>/dev/null

	"${AS_ROOT[@]}" "$SMBCLIENT" "//$NODE0/$SHARE" "$CREDS" \
		-c "rm $testfile" >/dev/null 2>&1

	subunit_report "$name" "$st" "$out"
}

# Run a single smbtorture test.
#   $1  test name
#   $2  share to connect to on node 0
#   $3  smbtorture test to run
smbtorture_run()
{
	local name="$1"
	local share="$2"
	local torture_test="$3"
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$SMBTORTURE" "//$NODE0/$share" "$CREDS" \
		"$torture_test" 2>&1)
	local st=$?

	subunit_report "$name" "$st" "$out"
}

# Extract the pid from the "notify daemon: [<vnn>:]<pid>..." line printed by
# net notify listen/trigger (read from stdin).
notifyd_pid_from_output()
{
	sed -n -E 's/^notify daemon: ([0-9]+:)?([0-9]+).*/\2/p'
}

# Pid of the background "net notify listen" started by notify_listen_start.
NOTIFY_LISTEN_PID=""

# Start "net notify listen" in the background, and wait (up to 5s) for it to
# register with the notify daemon.  Its output is written to a file.
# On failure, the listener is stopped, the test is reported as failed and
# 1 is returned.
#   $1  test name
#   $2  path to listen on
#   $3  file to write the output of the listener to
notify_listen_start()
{
	local name="$1"
	local path="$2"
	local outfile="$3"
	local i

	rm -f "$outfile"
	"${AS_ROOT[@]}" "$NET" "$CONF" notify listen "$path" 1 0 \
		>"$outfile" 2>&1 &
	NOTIFY_LISTEN_PID=$!

	for ((i = 0; i < 10; i++)); do
		if grep -q "^notify daemon:" "$outfile" 2>/dev/null; then
			return 0
		fi
		sleep 0.5
	done

	notify_listen_stop
	subunit_report "$name" 1 \
		"net notify listen failed to start: $(cat "$outfile")"
	rm -f "$outfile"
	return 1
}

# Stop the listener started by notify_listen_start.
notify_listen_stop()
{
	kill -9 "$NOTIFY_LISTEN_PID" 2>/dev/null
	wait "$NOTIFY_LISTEN_PID" 2>/dev/null
}

# Test MSG_SMB_NOTIFY_REC_CHANGE and MSG_SMB_NOTIFY_TRIGGER via
# net notify listen and net notify trigger.
net_notify_trigger_listen()
{
	local name="$1"
	subunit_start_test "$name"

	local testpath="/msg_upgrade_nt_$$"
	local outfile="$SELFTEST_TMPDIR/net_notify_listen_$$.out"

	notify_listen_start "$name" "$testpath" "$outfile" || return 1

	# Send trigger
	local trig_out
	trig_out=$("${AS_ROOT[@]}" "$NET" "$CONF" notify trigger \
		"${testpath}/file1" 1 1 2>&1)
	local trig_st=$?

	# Wait for event to appear in output (up to 10s)
	local received=0
	local i
	for ((i = 0; i < 20; i++)); do
		if grep -qF "1 file1" "$outfile"; then
			received=1
			break
		fi
		sleep 0.5
	done

	notify_listen_stop

	local listen_out
	listen_out=$(cat "$outfile")
	rm -f "$outfile"

	local st=0
	if [ "$trig_st" -ne 0 ] || [ "$received" -ne 1 ]; then
		st=1
	fi

	subunit_report "$name" "$st" \
		"Trigger status=$trig_st output=$trig_out
Listen output=$listen_out"
}

# Test MSG_SMB_NOTIFY_GET_DB, MSG_SMB_NOTIFY_DB, and
# MSG_SMB_NOTIFY_REC_CHANGES via smbstatus --notify.
smbstatus_notify()
{
	local name="$1"
	subunit_start_test "$name"

	local testpath="/msg_upgrade_db_$$"
	local outfile="$SELFTEST_TMPDIR/smbstatus_notify_$$.out"

	# Start background listener to register an active notification watch
	notify_listen_start "$name" "$testpath" "$outfile" || return 1

	# Hold registration alive for >2s so the 1s cluster reclog broadcast
	# timer fires
	sleep 3

	local out
	out=$("${AS_ROOT[@]}" "$SMBSTATUS" "$CONF" --notify 2>&1)
	local status_st=$?

	notify_listen_stop
	rm -f "$outfile"

	local st=$status_st
	if [ $st -eq 0 ] && ! echo "$out" | grep -qF "$testpath"; then
		st=1
	fi

	subunit_report "$name" "$st" \
		"smbstatus --notify status=$status_st output: $out"
}

# Test MSG_SMB_NOTIFY_STARTED by killing notifyd and verifying restart.
kill_notifyd()
{
	local name="$1"
	subunit_start_test "$name"

	local testpath="/msg_upgrade_kill_$$/x"
	local out
	out=$("${AS_ROOT[@]}" "$NET" "$CONF" notify trigger "$testpath" \
		1 1 2>&1)
	local old_pid
	old_pid=$(echo "$out" | notifyd_pid_from_output)

	if [ -z "$old_pid" ]; then
		subunit_report "$name" 1 \
			"Could not obtain notifyd pid from net notify trigger:
$out"
		return 1
	fi

	"${AS_ROOT[@]}" kill -9 "$old_pid" 2>/dev/null

	# Poll up to 15s for notifyd to be restarted by smbd parent with a new
	# pid
	local new_pid=""
	local i
	for ((i = 0; i < 15; i++)); do
		sleep 1
		out=$("${AS_ROOT[@]}" "$NET" "$CONF" notify trigger \
			"$testpath" 1 1 2>&1)
		new_pid=$(echo "$out" | notifyd_pid_from_output)
		if [ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ]; then
			break
		fi
	done

	if [ -z "$new_pid" ] || [ "$new_pid" = "$old_pid" ]; then
		subunit_report "$name" 1 \
			"notifyd not restarted within 15s (old_pid=$old_pid):
$out"
		return 1
	fi

	# Verify notify subsystem is functional after restart
	local tort_out
	tort_out=$("${AS_ROOT[@]}" "$SMBTORTURE" "//$NODE0/$SHARE" "$CREDS" \
		smb2.notify.dir 2>&1)
	local tort_st=$?

	subunit_report "$name" "$tort_st" \
		"smb2.notify.dir failed after notifyd restart: $tort_out"
}

# Apply the cluster functional level upgrade via net
cluster_level_upgrade()
{
	local name="$1"
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$NET" "$CONF" clusterlevel upgrade --apply 2>&1)
	local st=$?

	subunit_report "$name" "$st" "$out"
}

# Check that the output of net clusterlevel show reports the expected level
# (e.g. "2.0").
#   $1  expected level
#   $2  output of net clusterlevel show
cluster_level_in()
{
	echo "$2" | grep -qF "Active cluster functional level: $1"
}

# Test that net clusterlevel show reports the expected level.
cluster_level_show()
{
	local name="$1"
	local expected="$2"
	subunit_start_test "$name"

	local out
	out=$("${AS_ROOT[@]}" "$NET" "$CONF" clusterlevel show 2>&1)
	local st=$?

	if [ $st -eq 0 ] && ! cluster_level_in "$expected" "$out"; then
		st=1
	fi

	subunit_report "$name" "$st" \
		"Expected level '$expected' in output: $out"
}

# Poll "net clusterlevel show" until it reports the expected level or the
# timeout (in seconds) expires.  Returns 0 on success, 1 on timeout.
wait_for_cluster_level()
{
	local expected="$1"
	local timeout="${2:-10}"
	local out
	local i

	for ((i = 0; i < timeout; i++)); do
		out=$("${AS_ROOT[@]}" "$NET" "$CONF" clusterlevel show 2>&1)
		if cluster_level_in "$expected" "$out"; then
			return 0
		fi
		sleep 1
	done
	return 1
}

# Verify smbd is alive on all nodes and file I/O works.
#   $1  step name, used as test name prefix
#   $2  cluster level, used in the test names
check_smb_service()
{
	local step="$1"
	local level="$2"
	local nodes=("$NODE0" "$NODE1" "$NODE2")
	local i

	for i in 0 1 2; do
		run_test smbclient_ls \
			"$step: smbclient node$i (level $level)" "${nodes[i]}"
	done

	for i in 0 1 2; do
		run_test smbclient_put_get_rm \
			"$step: I/O node$i put/get/rm (level $level)" \
			"${nodes[i]}"
	done
}

# Send each of the messages tested by this script, which are sent as legacy
# messages at level 1.0 and as NDR-encoded messages (with a "_V1" suffix) at
# level 2.0, and verify that sender and receiver handle them correctly.
#   $1  step name, used as test name prefix
#   $2  cluster level, used in the test names
#   $3  kind of messages sent at this level ("legacy" or "NDR"), used in the
#       test names
#   $4  suffix of the names of the messages sent at this level (empty or
#       "_V1"), used in the test names
run_messaging_tests()
{
	STEP="$1"
	LEVEL="$2"
	MSG_KIND="$3"
	MSG_SFX="$4"

	run_msg_test "smbcontrol ping" "MSG_PING" \
		smbcontrol_reply "^PONG from pid " smbd ping

	run_msg_test "smbcontrol debug" "MSG_DEBUG" \
		smbcontrol_ok smbd debug 3

	run_msg_test "smbcontrol debuglevel" "MSG_REQ_DEBUGLEVEL" \
		smbcontrol_debuglevel 3

	run_msg_test "smbcontrol profile off" "MSG_PROFILE" \
		smbcontrol_ok smbd profile off

	run_msg_test "smbcontrol profilelevel" "MSG_REQ_PROFILELEVEL" \
		smbcontrol_profilelevel

	run_msg_test "smbcontrol pool-usage" "MSG_REQ_POOL_USAGE" \
		smbcontrol_pool_usage

	run_msg_test "smbcontrol dmalloc-mark" "MSG_REQ_DMALLOC_MARK" \
		smbcontrol_ok smbd dmalloc-mark

	run_msg_test "smbcontrol dmalloc-log-changed" \
		"MSG_REQ_DMALLOC_LOG_CHANGED" \
		smbcontrol_ok smbd dmalloc-log-changed

	run_msg_test "smbcontrol idmap delete" "ID_CACHE_DELETE" \
		smbcontrol_ok smbd idmap delete "UID 0"

	run_msg_test "smbcontrol idmap kill" "ID_CACHE_KILL" \
		smbcontrol_ok smbd idmap kill "UID 0"

	run_msg_test "smbcontrol reload-config" "MSG_SMB_CONF_UPDATED" \
		smbcontrol_ok smbd reload-config

	run_msg_test "smbcontrol reload-certs" "MSG_RELOAD_TLS_CERTIFICATES" \
		smbcontrol_ok smbd reload-certs

	run_msg_test "smbcontrol ringbuf-log" "MSG_REQ_RINGBUF_LOG" \
		smbcontrol_reply "." smbd ringbuf-log

	run_msg_test "smbcontrol close-share" "MSG_SMB_FORCE_TDIS" \
		smbcontrol_ok smbd close-share "$NO_SUCH_SHARE"

	run_msg_test "smbcontrol close-denied-share" \
		"MSG_SMB_FORCE_TDIS_DENIED" \
		smbcontrol_ok smbd close-denied-share "$NO_SUCH_SHARE"

	run_msg_test "smbcontrol kill-client-ip" "MSG_SMB_KILL_CLIENT_IP" \
		smbcontrol_ok smbd kill-client-ip "$TEST_NET_1_IP"

	run_msg_test "smbcontrol ip-dropped winbindd" "MSG_WINBIND_IP_DROPPED" \
		smbcontrol_ok winbindd ip-dropped "$TEST_NET_1_IP"

	run_msg_test "smbcontrol sleep" "MSG_SMB_SLEEP" \
		smbcontrol_ok smbd sleep 1

	# Only the smbd parent process replies.
	run_msg_test "smbcontrol num-children" "MSG_SMB_TELL_NUM_CHILDREN" \
		smbcontrol_reply "^[0-9]+ children$" smbd num-children

	# Inject SIGHUP: reload config
	run_msg_test "smbcontrol inject hup" "MSG_SMB_INJECT_FAULT" \
		smbcontrol_ok smbd inject hup

	run_msg_test "net rpc file close" "MSG_SMB_CLOSE_FILE" \
		net_rpc_file_close

	# Rename a file which is open by another smbd process. The renaming
	# smbd notifies the other smbd's (holding the same file open) about
	# the new name.
	run_msg_test "smb2.rename.rename-open" "MSG_SMB_FILE_RENAME" \
		smbtorture_run "$SHARE" smb2.rename.rename-open

	run_msg_test "smbcontrol notify-cleanup" "MSG_SMB_NOTIFY_CLEANUP" \
		smbcontrol_ok all notify-cleanup

	# Disconnect a client holding a Persistent Handle and wait for the
	# scavenger to reap it.
	run_msg_test "smb2.persistent-open.timeout_5" "MSG_SMB_SCAVENGER" \
		smbtorture_run "$CA_SHARE" smb2.persistent-open.timeout_5

	run_msg_test "smb2.notify.rmdir3" "MSG_SMB_NOTIFY_CANCEL_DELETED" \
		smbtorture_run "$SHARE" smb2.notify.rmdir3

	run_msg_test "net notify listen/trigger" \
		"MSG_SMB_NOTIFY_REC_CHANGE/TRIGGER" \
		net_notify_trigger_listen

	run_msg_test "smbstatus --notify" \
		"MSG_SMB_NOTIFY_GET_DB/DB/REC_CHANGES" \
		smbstatus_notify

	run_msg_test "kill notifyd and restart" "MSG_SMB_NOTIFY_STARTED" \
		kill_notifyd

	run_msg_test "smb2.notify.dir" "MSG_PVFS_NOTIFY" \
		smbtorture_run "$SHARE" smb2.notify.dir

	run_msg_test "smbcontrol disconnect-dc winbindd" \
		"MSG_WINBIND_DISCONNECT_DC" \
		smbcontrol_ok winbindd disconnect-dc

	# The winbindd parent replies with the global and per-domain state.
	run_msg_test "smbcontrol winbindd onlinestatus" \
		"MSG_WINBIND_ONLINESTATUS" \
		smbcontrol_reply "^PID [0-9:]+: global:(Online|Offline) " \
		winbindd onlinestatus

	# The winbindd parent replies with a dump of all its domains.
	run_msg_test "smbcontrol winbindd dump-domain-list" \
		"MSG_WINBIND_DUMP_DOMAIN_LIST" \
		smbcontrol_reply "^PID [0-9:]+: " \
		winbindd dump-domain-list

	# The winbindd parent forks a child which validates the cache and
	# replies with the result.
	run_msg_test "smbcontrol winbindd validate-cache" \
		"MSG_WINBIND_VALIDATE_CACHE" \
		smbcontrol_reply "^Winbindd cache is (NOT )?valid" \
		winbindd validate-cache

	# The winbindd parent forwards online/offline to its children, which
	# in turn tell the parent about the domain state
	# (MSG_WINBIND_DOMAIN_ONLINE/OFFLINE) and the idmap child about the
	# primary domain. Going offline is always followed by going online.
	run_msg_test "smbcontrol winbindd offline" \
		"MSG_WINBIND_OFFLINE" \
		smbcontrol_ok winbindd offline

	run_msg_test "smbcontrol winbindd online" \
		"MSG_WINBIND_ONLINE" \
		smbcontrol_ok winbindd online

	run_msg_test "smbcontrol smbd drvupgrade" \
		"MSG_PRINTER_DRVUPGRADE" \
		smbcontrol_ok smbd drvupgrade "testdriver"

	run_msg_test "smbcontrol smbd reload-printers" \
		"MSG_PRINTER_PCAP" \
		smbcontrol_ok smbd reload-printers

	run_test check_no_error_logs \
		"$STEP: check no messaging errors in logs (level $LEVEL)"
}

# ===========================================================================
# Step 1 - verify baseline operation at legacy level 1.0
# ===========================================================================

# If the starting level is wrong the environment was not set up correctly;
# all subsequent steps would be meaningless, so abort immediately.
if ! cluster_level_show "step1: cluster level is 1.0 at startup" "1.0"; then
	failed=$((failed + 1))
	echo "FATAL: expected starting level 1.0 - aborting test" >&2
	testok "$0" "$failed"
fi

check_smb_service "step1" "1.0"

# At level 1.0 smbcontrol sends legacy messages (non NDR)
run_messaging_tests "step1" "1.0" "legacy" ""

# ===========================================================================
# Step 2 - upgrade cluster level from 1.0 to 2.0
# ===========================================================================

run_test cluster_level_upgrade \
	"step2: net clusterlevel upgrade --apply (1.0 -> 2.0)"

# Poll until the new level is reported (up to 10 s).
if ! wait_for_cluster_level "2.0"; then
	echo "Timed out waiting for cluster level 2.0" >&2
fi

# Allow a moment for the MSG_CLUSTER_LEVEL_UPGRADED broadcast to propagate to
# all running daemons (smbd, notifyd, cleanupd, etc.) so that they update
# their in-memory cached level.
sleep 2

run_test cluster_level_show \
	"step2: cluster level is 2.0 after upgrade" "2.0"

# ===========================================================================
# Step 3 - verify NDR messaging and continued SMB service at level 2.0
# ===========================================================================

# At level 2.0 smbcontrol switches to NDR-encoded messages.  A reply
# means both the sender and receiver handle the new format correctly.
run_messaging_tests "step3" "2.0" "NDR" "_V1"

check_smb_service "step3" "2.0"

testok "$0" "$failed"
