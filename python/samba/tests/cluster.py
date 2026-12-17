# Unix SMB/CIFS implementation.
# Copyright (C) Ralph Boehme <slow@samba.org> 2026
# Copyright (C) Stefan Metzmacher <metze@samba.org> 2026
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

"""A cluster of real machines, reached over ssh, running real packages.

This allows running the existing cluster tests, unchanged, against
downstream packages on a downstream cluster.  Hand it three machines
with ctdb configured and helpers which install one of two builds on a
node, start and stop its services and reset the cluster, and the same
samba.tests.cfl tests that gate upstream will drive a rolling upgrade
across them.

The site sets up the cluster as it needs it, the helpers do whatever is
site specific: how packages are installed, how services are started and
stopped, how the cluster's state is wiped and what smb.conf the nodes
run.  This module does what is the same everywhere: it records what the
new build reports, moves the nodes between the builds, drains a node
before it is upgraded, joins the cluster to the domain with an offline
join and checks that the configuration has what the tests need.  The
machine account is provisioned once, with "net offlinejoin provision",
and every reset only restores it with "net offlinejoin requestodj".

    SAMBA_CLUSTER_DESTRUCTIVE=yes \\
    SAMBA_CLUSTER_NODES=node1,node2,node3 \\
    SAMBA_CLUSTER_UPGRADE_PACKAGES=/srv/cfl/upgrade-packages \\
    SAMBA_CLUSTER_START_SERVICES=/srv/cfl/start-services \\
    SAMBA_CLUSTER_STOP_SERVICES=/srv/cfl/stop-services \\
    SAMBA_CLUSTER_RESET_HOOK=/srv/cfl/reset \\
    SAMBA_CLUSTER_DOMAIN=EXAMPLE \\
    SAMBA_CLUSTER_REALM=ad.example.com \\
    SAMBA_CLUSTER_NETBIOS_NAME=smbcluster \\
    SAMBA_CLUSTER_SMB_USERNAME=administrator \\
    SAMBA_CLUSTER_SMB_PASSWORD=... \\
    SAMBA_CLUSTER_JOIN_USERNAME=Administrator \\
    SAMBA_CLUSTER_JOIN_PASSWORD=... \\
        python3 -m samba.tests.cluster_run

from a machine with the tests and the clients of the new build
installed, or from a developer build of it with PYTHONPATH=bin/python,
see samba.tests.cluster_run.  The nodes are managed over ssh.
The SMB clients and smbtorture run on the machine running the tests, so
that machine needs ssh and SMB access to the nodes.  In selftest, the
same code runs against the nodes of the cfl_upgrade environment, with
selftest/cfl_ssh_fake.sh standing in for ssh and the helpers.

    SAMBA_CLUSTER_DESTRUCTIVE     required, "yes": the cluster gets wiped,
                                  see below
    SAMBA_CLUSTER_NODES           required, three nodes in pnn order
    SAMBA_CLUSTER_UPGRADE_PACKAGES
                                  required, a command on this machine
                                  which installs a build on a node, see
                                  below
    SAMBA_CLUSTER_START_SERVICES  required, a command on this machine
                                  which starts services on a node, see
                                  below
    SAMBA_CLUSTER_STOP_SERVICES   required, the same for stopping them
    SAMBA_CLUSTER_RESET_HOOK      required, a command on this machine
                                  which resets and configures the
                                  cluster, see below
    SAMBA_CLUSTER_DOMAIN          required, the short domain name
    SAMBA_CLUSTER_REALM           required
    SAMBA_CLUSTER_NETBIOS_NAME    required, the cluster's name, one
                                  machine account for all of it
    SAMBA_CLUSTER_SMB_USERNAME    required, the domain account the SMB
                                  clients connect with
    SAMBA_CLUSTER_SMB_PASSWORD    required
    SAMBA_CLUSTER_JOIN_USERNAME   required, may join a machine
    SAMBA_CLUSTER_JOIN_PASSWORD   required
    SAMBA_CLUSTER_STATEDIR        default "/var/lib/samba", STATEDIR in
                                  "smbd -b", where the tests keep their
                                  files on the first node
    SAMBA_CLUSTER_ODJ_FILE        the provisioning data of the offline
                                  join, on this machine, default
                                  odj-<netbios name>.txt in
                                  ~/.cache/samba-cluster-tests
    SAMBA_CLUSTER_NEW_VERSION     default: what smbd of the new build
                                  reports
    SAMBA_CLUSTER_SSH             default "ssh -o BatchMode=yes"
    SAMBA_CLUSTER_SSH_USER        default "root"
    SAMBA_CLUSTER_SMBTORTURE      default: smbtorture of the build tree
                                  the tests run from, or from $PATH
    SAMBA_CLUSTER_SMB_ADDRESSES   default: SAMBA_CLUSTER_NODES, the
                                  names or addresses the SMB clients
                                  connect to, one for each node in the
                                  same order, e.g. static addresses of
                                  the nodes when ssh uses another
                                  network.  They have to stay with
                                  their node, not public addresses ctdb
                                  moves.

The three helpers run here, on the machine running the tests, with
<node> as SAMBA_CLUSTER_NODES names it.  Each is split like a shell
would, so it can carry arguments, and its output goes into the error if
it exits with anything other than 0.

    $SAMBA_CLUSTER_START_SERVICES <node> <ctdb|samba>
    $SAMBA_CLUSTER_STOP_SERVICES <node> <ctdb|samba>

"ctdb" is ctdb, "samba" all the Samba daemons the packages run next to
it, e.g. smb and winbind, in the order they need.  Samba is always
stopped before ctdb and started after it, and the tests drain the
node with "ctdb disable" and "ctdb stop" in between, see
ClusterNode.drain().  Stopping has to succeed for services which are not
installed yet as well, as provisioning stops everything before it
installs the stable build.  For example, with systemd:

    #!/bin/sh
    # start-services <node> <ctdb|samba>
    case "$2" in
    ctdb) units="ctdb" ;;
    samba) units="winbind smb" ;;
    *) exit 1 ;;
    esac
    exec ssh -o BatchMode=yes "root@$1" systemctl start $units

    #!/bin/sh
    # stop-services <node> <ctdb|samba>
    case "$2" in
    ctdb) units="ctdb" ;;
    samba) units="smb winbind" ;;
    *) exit 1 ;;
    esac
    exec ssh -o BatchMode=yes "root@$1" "
        for u in $units; do
            ! systemctl cat \\$u >/dev/null 2>&1 ||
            systemctl stop \\$u || exit
        done"

And to install a build:

    $SAMBA_CLUSTER_UPGRADE_PACKAGES <node> <stable|new>

It has to leave the packages of that build installed on the node, however
the site distributes them.  The node's services are stopped while it
runs, and it has to go back to the stable build after the new one as
well.  For example, with the RPMs of each build in a directory here:

    #!/bin/sh
    set -e
    node="$1"
    rpms="/srv/rpms/$2"
    tmp=$(ssh -o BatchMode=yes "root@$node" mktemp -d)
    trap 'ssh -o BatchMode=yes "root@$node" rm -rf "$tmp"' EXIT
    scp -o BatchMode=yes "$rpms"/*.rpm "root@$node:$tmp/"
    ssh -o BatchMode=yes "root@$node" \\
        rpm -Uvh --force --oldpackage "$tmp/*.rpm"

The tests only know the helper, not the packages, so after changing
what it installs, remove the marker in SAMBA_CLUSTER_STATEDIR on the
first node, see Cluster.stamp(), to provision the cluster again.

Before each testsuite the cluster is reset, see Cluster.reset(): the
tests stop the services of every node and install the stable build,
and the hook does the rest, as the site needs it:

    $SAMBA_CLUSTER_RESET_HOOK <node> <node> <node>

with the nodes in pnn order, while their services are stopped.  It has
to

 - wipe every persistent ctdb database on every node: they are per node
   copies of the same thing, and whichever node kept its copy would
   bring the old state back on recovery,
 - let ctdb allow nodes with different versions, "AllowMixedVersions =
   1" in ctdb.tunables or, with ctdb 4.23 or newer, a file in
   tunables.d,
 - and leave every node with the configuration the tests need, see
   below.

It may do anything else the site needs as well, also with ctdb running,
e.g. its own shares in the registry or its own join; ctdb is started
where the hook has not done so.  A Samba tool run with ctdb stores the
highest level of its build, though, so the tests which start at a lower
level fail with such a hook, see Cluster.reset().  Then the tests check
the configuration with "testparm -s", joins the domain with an offline
join if "net ads testjoin" does not already succeed, and starts the
Samba daemons.  For example, with the smb.conf for the tests in /srv/cfl here:

    #!/bin/sh
    set -e
    for node in "$@"; do
        scp -o BatchMode=yes /srv/cfl/smb.conf "root@$node:/etc/samba/"
        ssh -o BatchMode=yes "root@$node" "
            rm -f /var/lib/ctdb/persistent/*.tdb.*
            mkdir -p /etc/ctdb/tunables.d
            echo 'AllowMixedVersions = 1' \\
                >/etc/ctdb/tunables.d/cluster-test.tunables"
    done
    ssh -o BatchMode=yes "root@$1" \\
        "mkdir -p /clusterfs/cfl && chmod 0777 /clusterfs/cfl"

What the tests need from the configuration, checked after each reset,
see Cluster.check_config(); cfl_node_conf() in
selftest/target/Samba3.pm writes such a configuration for selftest:

 - "clustering = yes", a member of the domain, "security = ads",
 - "allow unsafe cluster upgrade = yes": during a rolling upgrade the
   nodes run different versions,
 - "machine password timeout = 0": the offline join of each reset
   restores the machine password of the provisioning data, which a
   password the nodes changed themselves would make outdated,
 - the shares [cfl] and [cfl_ca], the latter with "continuous
   availability = yes", on the cluster filesystem, writable for
   SAMBA_CLUSTER_SMB_USERNAME.

SAMBA_CLUSTER_STATEDIR may contain {NODEID}, which is replaced by the
node's index in SAMBA_CLUSTER_NODES, so that more than one node can live
on one machine, e.g. "/srv/cluster/node.{NODEID}/state".

Samba runs next to ctdb, not from ctdb's event scripts.  The tests
start and stop the services themselves, so none of them has to be
enabled at boot.

    !!! These tests are destructive. !!!  They install the stable build
    over whatever is there, have the reset hook wipe the cluster's state
    and join the cluster to a domain.  Point them only at a cluster you
    are willing to lose.

run() is for net, smbcontrol, smbstatus and wbinfo, from the build the
node runs.  net, smbcontrol and smbstatus create a messaging context and
connect to ctdbd, and cluster_level_db_check_or_update() then stores the
cluster functional levels they support as those of the node: from
another build, the node would advertise levels its daemons do not
support.  run() executes the tool on the node over ssh.

The SMB clients run on the machine running the tests, from the build
under test: smb_conn() connects the test process itself to a node with
the Python bindings, and client_run() and client_popen() run smbtorture.
Both use client_conf(), which does not enable clustering, so they do not
connect to ctdbd.

argv[0] is a bare tool name, taken from $PATH on the node; tests never
pass a path or a --configfile.
"""

import atexit
import base64
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

import samba.tests
from samba import credentials
from samba.samba3 import libsmb_samba_internal as libsmb
from samba.samba3 import param as s3param
from samba.tests.cluster_levels import (
    CLUSTER_LEVEL_DB,
    CLUSTER_LEVEL_GLOBAL_KEY,
    pack_cluster_level_global,
    parse_ranges,
)


class ClusterError(Exception):
    """Driving the cluster failed, as opposed to a test failing."""
    pass


def run_argv(argv, env=None, cwd=None, input=None):
    """Run argv, return (returncode, stdout and stderr together).

    Without input, stdin is /dev/null: ssh and the site helpers must not
    read the terminal of the test run.
    """
    if input is None:
        stdin = {"stdin": subprocess.DEVNULL}
    else:
        stdin = {"input": input}
    p = subprocess.run(argv, env=env, cwd=cwd, **stdin,
                       stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT,
                       universal_newlines=True, errors="replace")
    return p.returncode, p.stdout


def last_version_in(lines, pattern):
    """The version in the last line of lines which matches pattern.

    Logs are appended to across restarts, so the last match is the
    version running now.
    """
    found = None
    for line in lines:
        match = re.search(pattern, line)
        if match is not None:
            found = match.group(1)
    return found


def host_env():
    """The environment for ssh and scp.

    Without Kerberos settings of the test process, e.g. those of
    selftest, which must not reach a real login.
    """
    env = dict(os.environ)
    for name in ("KRB5_CONFIG", "KRB5CCNAME"):
        env.pop(name, None)
    return env


def required(name):
    value = os.environ.get(name)
    if not value:
        raise ClusterError("%s must be set for the cluster tests" % name)
    return value


def parse_testparm(out):
    """The sections of "testparm -s" output, e.g. {"global": {...}}.

    Names and values in lower case, as their case does not matter.
    """
    sections = {}
    current = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].lower(), {})
            continue
        name, sep, value = line.partition("=")
        if sep and current is not None:
            current[name.strip().lower()] = value.strip().lower()
    return sections


def parse_smbd_build_paths(out):
    """The paths in "smbd -b" output, e.g. {"CONFIGFILE": "/etc/..."}.

      Paths:
         SBINDIR: /usr/sbin
         CONFIGFILE: /etc/samba/smb.conf
    """
    paths = {}
    section = None
    for line in out.splitlines():
        if line and not line[0].isspace():
            section = line.strip().rstrip(":")
            continue
        if section != "Paths":
            continue
        name, sep, value = line.strip().partition(": ")
        if sep:
            paths[name] = value.strip()
    return paths


def parse_ctdb_nodestatus(out):
    """The flags of this node in "ctdb -X nodestatus" output, or None.

    The machine readable output has a header line and one line per node
    with 0 or 1 for each flag:

      |Node|IP|Disconnected|Unknown|Banned|Disabled|Unhealthy|Stopped|...
      |0|10.0.0.1|0|0|0|0|0|1|1|0|Y|

    The flags are returned in upper case, like "ctdb nodestatus" prints
    them, e.g. {"STOPPED", "INACTIVE"}, or {"OK"} without any flag.
    PartiallyOnline is left out: it says that some of the node's public
    interfaces are down, not that the node is unusable.
    """
    header = None
    for line in out.splitlines():
        fields = line.split("|")
        if len(fields) < 3 or fields[0] != "" or fields[-1] != "":
            continue
        fields = fields[1:-1]
        if fields[0] == "Node":
            header = fields
            continue
        if header is None or len(fields) != len(header):
            continue
        row = dict(zip(header, fields))
        if row.get("ThisNode") != "Y":
            continue
        flags = {name.upper() for name, value in row.items()
                 if name not in ("Node", "IP", "PartiallyOnline", "ThisNode")
                 and value == "1"}
        return flags or {"OK"}
    return None


def quote_argv(argv):
    return " ".join(shlex.quote(a) for a in argv)


class ClusterNode:
    """One machine of the cluster, reached over ssh as root."""

    def __init__(self, cluster, idx, host, smb_address=None):
        self.cluster = cluster
        self.idx = idx
        self.host = host
        self.smb_address = smb_address or host

    def _target(self):
        return "%s@%s" % (self.cluster.ssh_user, self.host)

    def argv_for(self, command, env=None):
        """The local argv which runs a shell command there."""
        if env:
            command = "env %s %s" % (
                " ".join("%s=%s" % (k, shlex.quote(v))
                         for k, v in sorted(env.items())),
                command)
        return self.cluster.ssh + [self._target(), command]

    def shell(self, command, env=None, input=None):
        """Run a shell command there.  Returns (returncode, output)."""
        return run_argv(self.argv_for(command, env), env=host_env(),
                        input=input)

    def output(self, command):
        """Run a shell command there.  Returns (returncode, stdout, stderr).

        For output used as data: stderr is kept apart, as ssh itself may
        print warnings there.
        """
        p = subprocess.run(self.argv_for(command), env=host_env(),
                           stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, errors="replace")
        return p.returncode, p.stdout, p.stderr

    def shell_popen(self, command, env=None, **kwargs):
        return subprocess.Popen(self.argv_for(command, env),
                                env=host_env(), **kwargs)

    #
    # Files on the host
    #

    def write_file(self, path, text):
        rc, out = self.shell("cat > %s" % shlex.quote(path), input=text)
        if rc != 0:
            raise ClusterError("could not write %s on %s: %s"
                               % (path, self.host, out))

    def read_file(self, path):
        rc, out, _ = self.output("cat %s" % shlex.quote(path))
        return out if rc == 0 else None

    def write_bytes(self, path, data):
        """write_file() for data which need not be text."""
        rc, out = self.shell("base64 -d > %s" % shlex.quote(path),
                             input=base64.b64encode(data).decode())
        if rc != 0:
            raise ClusterError("could not write %s on %s: %s"
                               % (path, self.host, out))

    def read_bytes(self, path):
        """read_file() for data which need not be text."""
        rc, out, _ = self.output("base64 -w0 %s" % shlex.quote(path))
        return base64.b64decode(out) if rc == 0 else None

    def remove_file(self, path):
        self.shell("rm -f %s" % shlex.quote(path))

    def path(self, path):
        """Where a path of the packages is on this node.

        The paths may contain {NODEID}, replaced by the node's index in
        SAMBA_CLUSTER_NODES, so that more than one node can live on one
        machine.
        """
        return path.replace("{NODEID}", str(self.idx))

    def __str__(self):
        return "node%d (%s)" % (self.idx, self.host)

    @property
    def name(self):
        # What an SMB client connects to, the same name ssh uses unless
        # SAMBA_CLUSTER_SMB_ADDRESSES gives another one.  It has to stay
        # with the node, the tests expect to reach this node there.
        return self.smb_address

    def run(self, argv, env=None):
        # argv[0] is a bare tool name and is left to the node's $PATH, so
        # that it comes from the build installed there now.
        return self.shell(quote_argv(argv), env)

    def popen(self, argv, env=None, **kwargs):
        return self.shell_popen(quote_argv(argv), env, **kwargs)

    #
    # Services
    #

    def _services(self, helper, action, group):
        """Start or stop "ctdb" or "samba" with that helper."""
        rc, out = run_argv(helper + [self.host, group], env=host_env())
        if rc != 0:
            raise ClusterError("could not %s %s on %s:\n%s"
                               % (action, group, self, out))

    def stop_samba(self):
        self._services(self.cluster.stop_services_helper, "stop", "samba")

    def stop_ctdb(self):
        self._services(self.cluster.stop_services_helper, "stop", "ctdb")

    def stop_services(self):
        self.stop_samba()
        self.stop_ctdb()

    def hosts_public_ips(self):
        """Whether this node still hosts public addresses.

        False if the cluster has none.
        """
        rc, out, _ = self.output("ctdb pnn")
        pnn = out.strip()
        if rc != 0 or not pnn.isdigit():
            return True
        rc, out = self.run(["ctdb", "-X", "ip"])
        if rc != 0:
            return True
        # "|Public IP|Node|" and then "|10.0.0.1|0|"
        for line in out.splitlines():
            fields = line.split("|")
            if len(fields) >= 3 and fields[2] == pnn:
                return True
        return False

    def drain(self):
        """Take this node out of the cluster before it is updated.

        "ctdb disable" moves the public addresses, so the clients
        reconnect to the other nodes, while the node stays active: the
        Samba daemons still reach the databases and shut down cleanly.
        Only then "ctdb stop" and ctdb itself.  Stopping ctdb while the
        Samba daemons still run would freeze the databases under them,
        e.g. in the middle of a persistent store, see
        https://bugzilla.samba.org/show_bug.cgi?id=16492.
        """
        rc, out = self.run(["ctdb", "disable"])
        if rc != 0:
            raise ClusterError("could not disable %s: %s" % (self, out))
        self.wait_for(lambda: "DISABLED" in (self.ctdb_flags() or ()),
                      "%s did not become disabled" % self)
        self.wait_for(lambda: not self.hosts_public_ips(),
                      "%s did not release its public addresses" % self)

        self.stop_samba()

        rc, out = self.run(["ctdb", "stop"])
        if rc != 0:
            raise ClusterError("could not stop %s: %s" % (self, out))
        self.wait_for(lambda: "STOPPED" in (self.ctdb_flags() or ()),
                      "%s did not stop" % self)

        self.stop_ctdb()

    def start_ctdb(self):
        self._services(self.cluster.start_services_helper, "start", "ctdb")

    def wait_ctdb_ok(self):
        """Wait until ctdb has this node active in the cluster.

        "ctdb continue" is only needed with "start as stopped" in
        ctdb.conf: a restarted ctdbd does not keep the STOPPED flag
        "ctdb stop" set.
        """
        self.wait_for(lambda: self.ctdb_flags() is not None,
                      "ctdb on %s did not start" % self)
        rc, out = self.run(["ctdb", "continue"])
        if rc != 0:
            raise ClusterError("could not continue %s: %s" % (self, out))
        # In case DISABLED from drain() survived the restart,
        # or ctdb.conf says "start as disabled".
        rc, out = self.run(["ctdb", "enable"])
        if rc != 0:
            raise ClusterError("could not enable %s: %s" % (self, out))
        self.wait_for(self.ctdb_ready,
                      "%s did not become ready" % self)

    def ctdb_ready(self):
        """Whether the Samba daemons can start on this node now.

        Active is not enough: until ctdbd is RUNNING and the recovery
        its rejoining triggered is over, attaching a database can fail,
        and smbd gives up when it cannot attach cluster_level.tdb.
        """
        if self.ctdb_flags() != {"OK"}:
            return False
        rc, _ = self.run(["ctdb", "runstate", "running"])
        if rc != 0:
            return False
        rc, out = self.run(["ctdb", "status"])
        return rc == 0 and "Recovery mode:NORMAL" in out

    def start_samba(self):
        self._services(self.cluster.start_services_helper, "start", "samba")

    def start_services(self):
        self.start_ctdb()
        self.wait_ctdb_ok()
        self.start_samba()

    #
    # Installing a build
    #

    def install_packages(self, build):
        """Have SAMBA_CLUSTER_UPGRADE_PACKAGES install that build here."""
        rc, out = run_argv(self.cluster.upgrade_packages +
                           [self.host, build], env=host_env())
        if rc != 0:
            raise ClusterError("installing the %s build on %s failed:\n%s"
                               % (build, self, out))

    def install(self, build):
        # Drain the node first, so the rest of the cluster takes over
        # while this one is still up and keeps serving while it is down.
        self.drain()
        self.install_packages(build)
        self.start_services()

        self.wait_for(self.serves_smb,
                      "%s did not serve SMB again after installing the %s "
                      "build" % (self, build))

    def ctdb_flags(self):
        """This node's ctdb flags, or None while its ctdbd does not answer.

        "ctdb nodestatus" exits with the node's flags, so its exit code
        says nothing about whether it worked.
        """
        rc, out = self.run(["ctdb", "-X", "nodestatus"])
        return parse_ctdb_nodestatus(out)

    def serves_smb(self):
        rc, _ = self.run(["smbcontrol", "smbd", "ping"])
        return rc == 0

    def wait_for(self, predicate, what, timeout=300):
        deadline = time.time() + timeout
        while True:
            try:
                if predicate():
                    return
            except OSError:
                pass
            if time.time() >= deadline:
                raise ClusterError("%s within %ds" % (what, timeout))
            time.sleep(5)

    #
    # What is running now
    #

    def running_versions(self):
        return {
            "ctdbd": self._ctdbd_version(),
            "smbd": self._smbd_version(),
        }

    def _smbd_version(self):
        """The version of the binary the running smbd executes.

        smbd logs to a file unless configured otherwise, so its startup
        line is not necessarily in the journal; ask the running process.
        """
        rc, out, _ = self.output("smbcontrol smbd ping")
        # "PONG from pid 0:12345"
        match = re.search(r"^PONG from pid (?:\d+:)?(\d+)", out, re.M)
        if match is None:
            return None
        # A binary replaced on disk is not the one running.
        rc, out, _ = self.output(
            'exe=$(readlink /proc/%s/exe) && '
            'case "$exe" in *" (deleted)") exit 1;; esac && '
            '"$exe" --version' % match.group(1))
        if rc != 0:
            return None
        return last_version_in(out.splitlines(), r"^Version (\S+)")

    def _ctdbd_version(self):
        """The version of the binary the running ctdbd executes.

        ctdbd has no --version, but the ctdb tool comes from the same
        package and reports its own, a string ctdbd has as well, for its
        startup message.  So the running ctdbd has the installed version
        if its binary has that string.  Whether the old binary was
        replaced on disk does not tell: a test setup may keep it, e.g.
        the stand-in for ssh of selftest.
        """
        rc, out, _ = self.output("ctdb getpid")
        pid = out.strip()
        if rc != 0 or not pid.isdigit():
            return None
        rc, out, _ = self.output("ctdb version")
        version = out.strip()
        if rc != 0 or not version:
            return None
        # The strings in the binary, which are NUL terminated, one per
        # line, so that 4.25.1 does not match 4.25.10.
        rc, out, _ = self.output(
            "tr '\\0' '\\n' </proc/%s/exe | grep -x -q -F -- %s"
            % (pid, shlex.quote(version)))
        if rc != 0:
            return None
        return version


class Cluster:
    """The cluster a test runs against, configured entirely from the
    environment."""

    # The two builds a rolling upgrade moves between.
    STABLE = "stable"
    NEW = "new"

    # The shares the tests use, see cfl_node_conf() in
    # selftest/target/Samba3.pm. ca_share is continuously available.
    share = "cfl"
    ca_share = "cfl_ca"

    def __init__(self):
        self.nodes = []
        self.domain = None
        self.username = None
        self.password = None
        self._authfile = None
        self._new_ranges = None

    def smb_conn(self, node, share=None, multi_threaded=False):
        """An SMB connection from this process to a share on node, by
        default the test share.

        multi_threaded lets other Python threads run while a request
        waits, for clients in threads of their own, see
        samba.tests.cluster_load.
        """
        lp = self.client_lp
        creds = credentials.Credentials()
        creds.guess(lp)
        creds.set_domain(self.domain)
        creds.set_username(self.username)
        creds.set_password(self.password)
        return libsmb.Conn(node.name, share or self.share, lp, creds,
                           multi_threaded=multi_threaded)

    @staticmethod
    def client_binary(name):
        """Where an SMB client of the build under test is.

        SAMBA_CLUSTER_<NAME>, e.g. SAMBA_CLUSTER_SMBTORTURE, if set, then
        the bin directory of a build tree the tests run from, then $PATH,
        e.g. for the tests and the clients installed from packages.
        """
        path = os.environ.get("SAMBA_CLUSTER_%s"
                              % name.upper().replace("-", "_"))
        if path:
            return path
        path = os.path.join(samba.tests.BINDIR, name)
        if os.path.exists(path):
            return path
        path = shutil.which(name)
        if path is None:
            raise ClusterError("no %s: neither in %s nor in $PATH, set "
                               "SAMBA_CLUSTER_%s"
                               % (name, samba.tests.BINDIR,
                                  name.upper().replace("-", "_")))
        return path

    def _client(self, argv, env):
        """argv and environment of an SMB client of the build under test."""
        client_env = dict(os.environ)
        client_env["SMB_CONF_PATH"] = self.client_conf()
        if env:
            client_env.update(env)
        argv = [self.client_binary(argv[0])] + list(argv[1:])
        return argv, client_env

    def client_run(self, argv, env=None):
        """Run an SMB client of the build under test on this machine.

        Returns (returncode, output).
        """
        argv, env = self._client(argv, env)
        return run_argv(argv, env=env)

    def client_popen(self, argv, env=None, **kwargs):
        """The same, left running.  Returns a subprocess.Popen."""
        argv, env = self._client(argv, env)
        return subprocess.Popen(argv, env=env, **kwargs)

    def unc(self, node):
        return "//%s/%s" % (node.name, self.share)

    def creds(self):
        """The credentials argument an SMB client takes.

        A file rather than -U, as argv is world readable through ps.
        mkstemp() makes the file 0600.
        """
        if self._authfile is None:
            fd, path = tempfile.mkstemp(prefix="samba-cluster-tests-")
            atexit.register(os.unlink, path)
            with os.fdopen(fd, "w") as f:
                f.write("username = %s\npassword = %s\ndomain = %s\n"
                        % (self.username, self.password, self.domain))
            self._authfile = path
        return "--authentication-file=%s" % self._authfile

    def setup(self):
        # Also checked when the tests are planned, but this is what
        # actually wipes the cluster.
        if os.environ.get("SAMBA_CLUSTER_DESTRUCTIVE") != "yes":
            raise ClusterError("the cluster tests reinstall and "
                               "reconfigures every node, set "
                               "SAMBA_CLUSTER_DESTRUCTIVE=yes if you "
                               "really want that")

        self.domain = required("SAMBA_CLUSTER_DOMAIN")
        self.username = required("SAMBA_CLUSTER_SMB_USERNAME")
        self.password = required("SAMBA_CLUSTER_SMB_PASSWORD")

        self.ssh = shlex.split(os.environ.get("SAMBA_CLUSTER_SSH",
                                              "ssh -o BatchMode=yes"))
        self.ssh_user = os.environ.get("SAMBA_CLUSTER_SSH_USER", "root")
        self.upgrade_packages = shlex.split(
            required("SAMBA_CLUSTER_UPGRADE_PACKAGES"))
        self.start_services_helper = shlex.split(
            required("SAMBA_CLUSTER_START_SERVICES"))
        self.stop_services_helper = shlex.split(
            required("SAMBA_CLUSTER_STOP_SERVICES"))
        self.reset_hook = shlex.split(
            required("SAMBA_CLUSTER_RESET_HOOK"))

        hosts = [h.strip()
                 for h in required("SAMBA_CLUSTER_NODES").split(",")
                 if h.strip()]
        # The tests upgrade nodes 1, 2 and 0, in that order.
        if len(hosts) != 3:
            raise ClusterError("the cluster tests need three nodes, got %r"
                               % hosts)
        smb_addresses = [a.strip() for a in
                         os.environ.get("SAMBA_CLUSTER_SMB_ADDRESSES",
                                        "").split(",")
                         if a.strip()]
        if smb_addresses and len(smb_addresses) != len(hosts):
            raise ClusterError("SAMBA_CLUSTER_SMB_ADDRESSES needs one "
                               "address for each of %r, got %r"
                               % (hosts, smb_addresses))
        if not smb_addresses:
            smb_addresses = hosts
        self.nodes = [ClusterNode(self, i, host, smb_address)
                      for i, (host, smb_address)
                      in enumerate(zip(hosts, smb_addresses))]

        self.realm = required("SAMBA_CLUSTER_REALM")
        self.netbios_name = required("SAMBA_CLUSTER_NETBIOS_NAME")
        self.join_user = required("SAMBA_CLUSTER_JOIN_USERNAME")
        self.join_password = required("SAMBA_CLUSTER_JOIN_PASSWORD")
        # Where the packages keep the node's own state, STATEDIR in
        # "smbd -b", on a node under node.path().
        self.state_dir = os.environ.get("SAMBA_CLUSTER_STATEDIR",
                                        "/var/lib/samba")

        # On node 0, where provision() runs: it records that this
        # cluster is done, and has no business on the exported
        # filesystem or among the config.
        self.marker = os.path.join(self.state_dir, "cfl_provisioned")
        # Also on node 0: what the new build's smbd reports, and the
        # cluster functional levels it offers.
        self.new_version_file = os.path.join(self.state_dir,
                                             "cfl_new_version")
        self.new_ranges_file = os.path.join(self.state_dir,
                                            "cfl_new_ranges")
        # On this machine: the machine account, provisioned for an
        # offline join, see join_domain().  It holds the machine
        # password, so it is only readable by us.  Kept across runs, so
        # the account in the domain is only provisioned again when it
        # has to be.
        self.odj_file = os.environ.get("SAMBA_CLUSTER_ODJ_FILE")
        if not self.odj_file:
            cache = os.environ.get("XDG_CACHE_HOME",
                                   os.path.expanduser("~/.cache"))
            self.odj_file = os.path.join(cache, "samba-cluster-tests",
                                         "odj-%s.txt" % self.netbios_name)

        self._new_version = (os.environ.get("SAMBA_CLUSTER_NEW_VERSION")
                             or None)

        # For smb_conn(), loaded only once: it wraps the global parameters
        # of the process, so loading it again would free strings that a
        # connection in another thread may still use.
        self.client_lp = s3param.get_context()
        self.client_lp.load(self.client_conf())

        self.provision()

    #
    # Provisioning: once per cluster
    #

    def provision(self):
        """Prepare the cluster for the tests, once per cluster.

        Records what the new build reports, see record_new_build(), and
        installs the stable build on every node.  The configuration of
        the nodes and the cluster's state are the reset hook's, see
        reset().

        Marked on node 0 when it is done, because make_cluster() runs
        once per testsuite.  The mark is a hash of everything this puts
        on the nodes, see stamp(), so changing any of it provisions again
        by itself.
        """
        stamp = self.stamp()
        marker = self.nodes[0].path(self.marker)
        if self.nodes[0].read_file(marker) == stamp:
            return

        # From here on the cluster no longer is what the marker says,
        # until provisioning has finished.
        self.nodes[0].remove_file(marker)

        self.record_new_build()
        for node in self.nodes:
            node.stop_services()
            node.install_packages(Cluster.STABLE)
            self.check_build_paths(node, Cluster.STABLE)

        # The package makes this directory, but say so rather than
        # finding out at the last step of provisioning.
        self.nodes[0].shell("mkdir -p %s"
                            % shlex.quote(os.path.dirname(marker)))
        self.nodes[0].write_file(marker, stamp)

    def record_new_build(self):
        """Record what the new build reports, on node 0.

        The version its smbd reports: the package version can leave out
        a release candidate or a vendor suffix, so ask the binary.  And
        the cluster functional levels it offers, which the tests compare
        with those of the stable build.  The tools need the libraries of
        their own build, so this runs on node 0 with the new build
        installed, before provision() installs the stable one.
        """
        node = self.nodes[0]
        node.stop_services()
        node.install_packages(Cluster.NEW)
        self.check_build_paths(node, Cluster.NEW)

        rc, out, err = node.output("smbd --version")
        version = None
        if rc == 0:
            version = last_version_in(out.splitlines(), r"^Version (\S+)")
        if version is None:
            raise ClusterError("could not read the version of the new "
                               "smbd on %s:\n%s%s" % (node, out, err))
        node.write_file(node.path(self.new_version_file), version + "\n")

        # --configfile=/dev/null: ctdb is down, this only asks the
        # binary what it was built with.
        rc, out, err = node.output("net --configfile=/dev/null "
                                   "clusterlevel features")
        if rc != 0 or not parse_ranges(out):
            raise ClusterError("could not read the cluster functional "
                               "levels of the new build on %s:\n%s%s"
                               % (node, out, err))
        node.write_file(node.path(self.new_ranges_file), out)

    def check_build_paths(self, node, build):
        """The directory the tests keep their files in on a node has to
        be the one of the packages, so that provisioning does not have to
        create it."""
        rc, out, err = node.output("smbd -b")
        paths = parse_smbd_build_paths(out)
        for name, var, ours in (
                ("STATEDIR", "SAMBA_CLUSTER_STATEDIR", self.state_dir),):
            theirs = paths.get(name)
            if theirs is None:
                raise ClusterError("no %s in \"smbd -b\" of the %s build "
                                   "on %s:\n%s%s"
                                   % (name, build, node, out, err))
            ours = node.path(ours)
            if os.path.normpath(theirs) != os.path.normpath(ours):
                raise ClusterError("the %s build on %s has %s %s, set %s "
                                   "to that rather than %s"
                                   % (build, node, name, theirs, var, ours))

    # What the tests need from the configuration, as "testparm -s" prints
    # it: the values which differ from the defaults.
    REQUIRED_GLOBALS = {
        "clustering": "yes",
        "security": "ads",
        "allow unsafe cluster upgrade": "yes",
        "machine password timeout": "0",
    }
    REQUIRED_SHARES = {
        share: {},
        ca_share: {"continuous availability": "yes"},
    }

    def check_config(self, node):
        """Fail early if a node lacks what the tests need, see the module
        docstring, rather than somewhere in a test."""
        rc, out, err = node.output("testparm -s")
        if rc != 0:
            raise ClusterError("testparm -s failed on %s:\n%s%s"
                               % (node, out, err))
        sections = parse_testparm(out)
        missing = []
        for name, value in self.REQUIRED_GLOBALS.items():
            if sections.get("global", {}).get(name) != value:
                missing.append("[global] %s = %s" % (name, value))
        for share, params in self.REQUIRED_SHARES.items():
            if share not in sections:
                missing.append("[%s]" % share)
                continue
            for name, value in params.items():
                if sections[share].get(name) != value:
                    missing.append("[%s] %s = %s" % (share, name, value))
        if missing:
            raise ClusterError("the configuration of %s lacks what the "
                               "tests need, see SAMBA_CLUSTER_RESET_HOOK:"
                               "\n  %s\n%s"
                               % (node, "\n  ".join(missing),
                                  out))

    def stamp(self):
        """What this cluster is currently provisioned for.

        What provision() depends on goes into the hash: the nodes and the
        helper which installs the builds.  A marker which still matches
        therefore means the cluster really is prepared the way this run wants
        it, rather than the way some earlier run did.

        To provision again regardless, remove the marker file.
        """
        h = hashlib.sha256()
        for node in self.nodes:
            h.update(node.host.encode("utf-8") + b"\0")
        for arg in self.upgrade_packages:
            h.update(arg.encode("utf-8") + b"\0")
        return h.hexdigest() + "\n"

    def _with_join_credentials(self, node, argv_func):
        """Run net on node with the join account in a credentials file.

        The password goes in a file rather than on the command line:
        argv is world readable through ps, and this is an account which
        may create machines in the domain.  mktemp makes the file 0600
        and "cat >" keeps that.
        """
        rc, out, err = node.output("mktemp")
        if rc != 0:
            raise ClusterError("no credentials file on %s: %s" % (node, err))
        authfile = out.strip()
        try:
            node.write_file(authfile,
                            "username = %s\npassword = %s\ndomain = %s\n"
                            % (self.join_user, self.join_password,
                               self.domain))
            return node.run(argv_func(authfile))
        finally:
            node.remove_file(authfile)

    def provision_machine_account(self):
        """Create or reset the machine account, for an offline join.

        "reuse" takes over an account an earlier run left behind, and
        sets a new machine password for it.  The provisioning data, with
        that password, is kept in odj_file on this machine.
        """
        node = self.nodes[0]
        # Before the account gets a new password that would be lost.
        os.makedirs(os.path.dirname(os.path.abspath(self.odj_file)),
                    mode=0o700, exist_ok=True)
        # "net offlinejoin provision" refuses to overwrite savefile, so it
        # goes into a directory of its own.
        rc, out, err = node.output("mktemp -d")
        if rc != 0:
            raise ClusterError("no directory for the provisioning data on "
                               "%s: %s" % (node, err))
        tmpdir = out.strip()
        savefile = os.path.join(tmpdir, "odj.txt")
        try:
            rc, out = self._with_join_credentials(
                node,
                lambda authfile: ["net", "offlinejoin", "provision",
                                  "-A", authfile,
                                  "domain=%s" % self.domain,
                                  "machine_name=%s" % self.netbios_name,
                                  "reuse",
                                  "savefile=%s" % savefile])
            if rc != 0:
                raise ClusterError("provisioning the machine account %s "
                                   "failed:\n%s" % (self.netbios_name, out))
            data = node.read_bytes(savefile)
        finally:
            node.shell("rm -rf %s" % shlex.quote(tmpdir))
        if not data:
            raise ClusterError("no provisioning data for %s from %s"
                               % (self.netbios_name, node))

        # Renamed into place, so that an interrupted write does not leave
        # a truncated file behind.
        tmpfile = self.odj_file + ".tmp"
        fd = os.open(tmpfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmpfile, self.odj_file)

    def request_offline_join(self):
        """Join with the provisioning data in odj_file.

        secrets.tdb is a persistent ctdb database in a cluster, so ctdb
        replicates the join to the other nodes.  Returns whether "net ads
        testjoin" is happy with the result.
        """
        node = self.nodes[0]
        with open(self.odj_file, "rb") as f:
            data = f.read()

        rc, out, err = node.output("mktemp")
        if rc != 0:
            raise ClusterError("no file for the provisioning data on %s: "
                               "%s" % (node, err))
        loadfile = out.strip()
        try:
            node.write_bytes(loadfile, data)
            rc, out = node.run(["net", "offlinejoin", "requestodj",
                                "loadfile=%s" % loadfile])
        finally:
            node.remove_file(loadfile)
        if rc != 0:
            raise ClusterError("the offline join of %s to %s failed:\n%s"
                               % (self.netbios_name, self.realm, out))

        rc, out = node.run(["net", "ads", "testjoin", "-P"])
        return rc == 0

    def join_domain(self):
        """Join the cluster to the domain, from node 0.

        Unless the reset hook did that already.  With the provisioning
        data of an earlier reset, if there is one, so that the account in
        the domain is left alone.  If that no longer works, e.g. because
        someone changed the machine password in the domain, the account is
        provisioned again.  The nodes do
        not change it themselves, see "machine password timeout" in
        cfl_node_conf() in selftest/target/Samba3.pm.
        """
        rc, _ = self.nodes[0].run(["net", "ads", "testjoin", "-P"])
        if rc == 0:
            # The reset hook joined the cluster already.
            return
        if os.path.exists(self.odj_file):
            try:
                if self.request_offline_join():
                    return
            except ClusterError as e:
                # E.g. provisioning data for another domain: provision
                # the account again.
                sys.stderr.write("ignoring the provisioning data in %s: "
                                 "%s\n" % (self.odj_file, e))
        self.provision_machine_account()
        if not self.request_offline_join():
            rc, out = self.nodes[0].run(["net", "ads", "testjoin", "-P"])
            raise ClusterError("the join to %s does not work:\n%s"
                               % (self.realm, out))

    @property
    def new_ranges(self):
        """The levels the new build offers, see record_new_build()."""
        if self._new_ranges is None:
            node = self.nodes[0]
            out = node.read_file(node.path(self.new_ranges_file))
            ranges = parse_ranges(out or "")
            if not ranges:
                raise ClusterError(
                    "no cluster functional levels of the new build "
                    "recorded in %s on %s; remove %s there to provision "
                    "again"
                    % (node.path(self.new_ranges_file), node,
                       node.path(self.marker)))
            self._new_ranges = ranges
        return self._new_ranges

    @property
    def new_version(self):
        """What the new build's smbd reports, see record_new_build(),
        unless SAMBA_CLUSTER_NEW_VERSION says otherwise."""
        if self._new_version is None:
            node = self.nodes[0]
            out = node.read_file(node.path(self.new_version_file))
            if not out or not out.strip():
                raise ClusterError(
                    "no version of the new build recorded in %s on %s; "
                    "remove %s there to provision again"
                    % (node.path(self.new_version_file), node,
                       node.path(self.marker)))
            self._new_version = out.strip()
        return self._new_version

    #
    # Back to the state every test starts from
    #

    def _store_level_record(self, level):
        """Store level as the active level with ctdb, from node 0.

        Only if there is no level yet: otherwise a Samba process ran
        already, possibly at a higher level.
        """
        admin = self.nodes[0]
        key = "0x" + CLUSTER_LEVEL_GLOBAL_KEY.hex()
        value = pack_cluster_level_global(level)

        def run(argv):
            rc, out, err = admin.output(quote_argv(argv))
            if rc != 0:
                raise ClusterError("%s on %s failed:\n%s%s"
                                   % (" ".join(argv), admin, out, err))
            return out

        run(["ctdb", "attach", CLUSTER_LEVEL_DB, "persistent"])
        # pfetch prints an empty line for a missing record.
        out = run(["ctdb", "pfetch", CLUSTER_LEVEL_DB, key])
        if out.strip():
            raise ClusterError("%s has a cluster level already, did "
                               "SAMBA_CLUSTER_RESET_HOOK run Samba?"
                               % CLUSTER_LEVEL_DB)
        run(["ctdb", "pstore", CLUSTER_LEVEL_DB, key, "0x" + value.hex()])

    def reset(self, build=STABLE, level=None):
        """Every node on build, by default the stable one, in a cluster set
        up afresh.

        Each testsuite needs a cluster which was never upgraded: raising
        the level cannot be undone, cluster_level_activate() panics on a
        downgrade, and the build under test may have converted records
        of the persistent databases to formats the stable build does not
        read.  So stop the whole cluster and install build, and
        have SAMBA_CLUSTER_RESET_HOOK wipe the cluster's state and
        configure the nodes, see the module docstring.  Then set the
        cluster up again, with ctdb only until the join: the join needs
        its databases, and winbindd does not start on a member which has
        not joined yet.  The first daemon to start stores the highest
        level of build.

        With level, that level is stored instead, while only ctdb runs,
        so that no Samba process ever ran above it, as on a cluster set
        up by older releases.  build has to support level.
        """
        for node in self.nodes:
            node.stop_services()
        for node in self.nodes:
            node.install_packages(build)

        rc, out = run_argv(self.reset_hook +
                           [node.host for node in self.nodes],
                           env=host_env())
        if rc != 0:
            raise ClusterError("SAMBA_CLUSTER_RESET_HOOK failed:\n%s" % out)

        # The start helper has to succeed for running services too, as
        # the hook may have started ctdb already.
        for node in self.nodes:
            node.start_ctdb()
        for node in self.nodes:
            node.wait_ctdb_ok()
        if level is not None:
            self._store_level_record(level)
        for node in self.nodes:
            self.check_config(node)
        self.join_domain()
        for node in self.nodes:
            node.start_samba()
        for node in self.nodes:
            node.wait_for(node.serves_smb,
                          "%s did not serve SMB after the reset" % node)

    #
    # The clients
    #

    def client_conf(self):
        """No smb.conf: the credentials include the domain."""
        return "/dev/null"


def make_cluster():
    """The cluster the SAMBA_CLUSTER_* variables describe, ready to use."""
    cluster = Cluster()
    cluster.setup()
    return cluster
