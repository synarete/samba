# Unix SMB/CIFS implementation.
# Copyright (C) Ralph Boehme <slow@samba.org> 2026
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

"""Base class for cluster rolling upgrade tests.

The tests get their cluster from samba.tests.cluster and only use
its interfaces, so they run against the selftest cluster and, with
samba.tests.cluster_run, against a real cluster.

Each test class starts with every node on the stable build, at the highest
cluster functional level that build offers, unless it resets the cluster
to another one, see Cluster.reset().  upgrade_node() moves one node to the
build under test, cluster_level_upgrade() raises the level once all nodes
support it.  The expectations follow the active level, which the class
keeps in "active": not every release adds a level, so the steps which need
a level above it use requireLevelBump().

Test methods run in name order and share the cluster, so they are
numbered steps that build on each other.  State that spans steps, such
as the background load, is kept on the class.

The test process never opens a clustered database itself.  Opening one
goes through dbwrap_open() to global_messaging_context() and
cluster_level_db_check_or_update(), which would store the levels of the
build the test imports as those of the node it is attached to.  All Samba
operations therefore run as separate processes.
"""

import datetime
import functools
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from unittest import SkipTest

import samba.tests
from samba import NTSTATUSError
from samba.tests.cluster_load import ClusterLoad
from samba.tests.cluster import (
    Cluster,
    ClusterError,
    make_cluster,
)
from samba.tests.cluster_levels import (
    format_level,
    highest_level,
    parse_node_ranges,
    parse_ranges,
)


def critical(func):
    """Mark a step that the later steps depend on.

    If the step fails, setUp() skips the remaining steps of the class, so
    a failed upgrade is reported once rather than by every later step.
    """
    @functools.wraps(func)
    def wrapper(self, *args, **kwargs):
        try:
            return func(self, *args, **kwargs)
        except SkipTest:
            raise
        except Exception:
            type(self).blocked = "%s failed" % func.__name__
            raise
    return wrapper


class Load:
    """Background SMB and winbind traffic against one node.

    Runs an smbtorture open/close benchmark, which exercises the
    clustered share mode and lock records, and a wbinfo loop against
    winbindd on the node.  Stop the load before the node goes down: the
    cluster has no public addresses and the clients use no persistent
    handles, so a dropped connection is not recovered.

    The benchmark gets a time limit longer than any test window and is
    killed by stop(); the test checks that it was still running then.

    With smb=False there is only the wbinfo loop, for a node which only
    runs winbindd.
    """

    # Longer than the longest window a test opens.
    TIMELIMIT = 900

    # A node leaving or rejoining the cluster freezes the databases
    # during the recovery, but winbindd on the other nodes keeps
    # answering, so every failed wbinfo call fails the load.  Every
    # failure is recorded with a timestamp, see failures, so that it can
    # be compared with the recoveries in the ctdb logs.
    MAX_CONSECUTIVE_FAILURES = 1

    def __init__(self, cluster, node, logpath, basedir, smb=True):
        self.cluster = cluster
        self.node = node
        self.logpath = logpath
        self.basedir = basedir
        self.rounds = 0
        self.wbinfo_error = None
        self.bench = None
        self.bench_log = None
        # (UTC timestamp, wbinfo argument, return code, first line of
        # the output) of every failed wbinfo call
        self.failures = []
        self.max_consecutive = 0

        # A directory per load: stop() removes it, and loads overlap,
        # the node 1 load starts before the node 0 one is stopped.
        os.makedirs(basedir, exist_ok=True)

        if smb:
            self._start_bench()

        self.stopping = threading.Event()
        self.wbinfo = threading.Thread(target=self._wbinfo_loop, daemon=True)
        self.wbinfo.start()

    def _start_bench(self):
        cluster = self.cluster
        node = self.node
        basedir = self.basedir
        self.bench_log = open(self.logpath, "w")
        self.bench = cluster.client_popen(
            # --basedir: without it smbtorture creates its output
            # directory in the current directory, see
            # torture_context_init(), which may not be writable:
            #
            #   torture_context_init() failed: Permission denied
            ["smbtorture", "--basedir=%s" % basedir, cluster.unc(node),
             cluster.creds(),
             "--option=torture:timelimit=%d" % self.TIMELIMIT,
             "smb2.bench.path-contention-shared"],
            stdout=self.bench_log, stderr=subprocess.STDOUT)

    def _wbinfo_loop(self):
        consecutive = 0
        while not self.stopping.is_set():
            for arg in ("-p", "-P", "-u"):
                rc, out = self.node.run(["wbinfo", arg])
                if rc != 0:
                    break
            if rc == 0:
                consecutive = 0
                self.rounds += 1
            else:
                consecutive += 1
                self.max_consecutive = max(self.max_consecutive,
                                           consecutive)
                first = (out.strip().splitlines() or [""])[0]
                self.failures.append((
                    datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    arg, rc, first))
                if consecutive >= self.MAX_CONSECUTIVE_FAILURES:
                    self.wbinfo_error = (
                        "wbinfo %s failed %d times in a row on %s:\n%s" %
                        (arg, consecutive, self.node, out))
                    return
            self.stopping.wait(1)

    def alive(self):
        """Why the load is not still running, or None if it is."""
        if self.bench is not None and self.bench.poll() is not None:
            return ("the smbtorture benchmark on %s exited early (%s):\n%s" %
                    (self.node, self.bench.returncode, self.tail()))
        if self.wbinfo_error is not None:
            return self.wbinfo_error
        if not self.wbinfo.is_alive():
            return "the wbinfo loop on %s stopped" % self.node
        # It must also have completed rounds.
        if self.rounds == 0:
            return "the wbinfo loop on %s completed no rounds" % self.node
        return None

    def stop(self):
        self.stopping.set()
        self.wbinfo.join(timeout=30)
        if self.bench is not None:
            self.bench.terminate()
            try:
                self.bench.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.bench.kill()
                self.bench.wait()
            self.bench_log.close()

        # smbtorture removes its output directory when it finishes, see
        # torture_deltree_outputdir(), but it is killed here.
        shutil.rmtree(self.basedir, ignore_errors=True)

    def failure_report(self):
        """The recorded wbinfo failures, one per line."""
        if not self.failures:
            return "no wbinfo failures on %s\n" % self.node
        lines = ["%d wbinfo failures on %s, at most %d in a row:"
                 % (len(self.failures), self.node, self.max_consecutive)]
        lines += ["  %s wbinfo %s rc=%d: %s" % f for f in self.failures]
        return "\n".join(lines) + "\n"

    def write_failures(self):
        try:
            with open(self.logpath + ".wbinfo", "w") as f:
                f.write(self.failure_report())
        except OSError:
            pass

    def tail(self, lines=20):
        try:
            with open(self.logpath, errors="replace") as f:
                return "".join(f.readlines()[-lines:])
        except OSError:
            return ""


class ClusterUpgradeTest(samba.tests.TestCase):
    """A cluster in the state before an upgrade, and ways to drive it."""

    # Set by @critical when a step the rest depends on fails.
    blocked = None

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()

        cls.cluster = make_cluster()
        cls.cluster.reset()

        cls.nodes = cls.cluster.nodes
        cls.admin = cls.nodes[0]

        # The ranges each build offers.  Every node runs the stable build
        # now, so ask one of them.  A fresh cluster starts at the highest
        # level of the build its first node runs.
        cls.new_ranges = cls.cluster.new_ranges
        rc, out = cls.admin.run(["net", "clusterlevel", "features"])
        cls.stable_ranges = parse_ranges(out)
        if rc != 0 or not cls.stable_ranges:
            raise ClusterError("no cluster functional level from the "
                               "stable build on %s:\n%s" % (cls.admin, out))
        cls.new_highest = highest_level(cls.new_ranges)
        cls.stable_highest = highest_level(cls.stable_ranges)
        cls.new_level = format_level(cls.new_highest)
        # The active level, as a (major, minor) tuple.  A fresh cluster
        # is at the highest level of the stable build; whatever changes
        # it updates this, see set_active().
        cls.active = cls.stable_highest
        cls.start_level = format_level(cls.active)
        cls.loads = {}
        # Files of the test, its clients and the processes it starts.
        # Kept after the test, for a look at the client logs.
        cls.workdir = tempfile.mkdtemp(prefix="%s-" % cls.__name__,
                                       dir=os.environ.get("SELFTEST_TMPDIR"))

    @classmethod
    def tearDownClass(cls):
        # Loads whose stop step was skipped after a failed @critical step
        for load in getattr(cls, "loads", {}).values():
            load.stop()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        if self.blocked is not None:
            self.skipTest(self.blocked)

    def workpath(self, name):
        """A file in the test's directory on this machine."""
        return os.path.join(self.workdir, name)

    #
    # Running things
    #

    def assertRunOk(self, node, argv, env=None, msg=None):
        """Run an administrative tool on a node, fail unless it succeeds."""
        rc, out = node.run(argv, env=env)
        text = "%s: %s\n%s" % (node, " ".join(argv), out)
        self.assertEqual(rc, 0, "%s\n%s" % (msg, text) if msg else text)
        return out

    #
    # Addressing the cluster
    #

    def set_admin_node(self, idx):
        """Run net and smbcontrol on this node from now on.

        They connect to the cluster, so they must come from the build the
        node runs, see the module docstring of samba.tests.cluster.
        """
        type(self).admin = self.nodes[idx]
        print("driving the cluster from %s" % self.admin)

    def net(self, *args):
        return self.admin.run(["net"] + list(args))

    def smbcontrol(self, *args):
        return self.admin.run(["smbcontrol"] + list(args))

    #
    # Assertions about one node
    #

    def assertSmbService(self, node):
        """The node serves SMB: a file written to it reads back unchanged."""
        name = "cluster_upgrade_io_%d.tmp" % os.getpid()
        content = b"cluster upgrade I/O test\n"
        try:
            conn = self.cluster.smb_conn(node)
            conn.savefile(name, content)
            try:
                got = conn.loadfile(name)
            finally:
                conn.unlink(name)
        except NTSTATUSError as e:
            self.fail("%s does not serve SMB: %s" % (node, e))
        self.assertEqual(got, content, "%s read back something else" % node)

    def assertNodeBuild(self, node, new):
        """Check the node runs the build under test (new) or the stable one.

        Every daemon running_versions() reports on must agree.  ctdbd is
        checked as well as smbd, so a node with only smbd upgraded fails
        here instead of later, when raising the level fails.
        """
        versions = node.running_versions()

        why = ["%s should be running the %s build" %
               (node, "new" if new else "stable"),
               "build under test: %s" % self.cluster.new_version]
        for daemon, version in sorted(versions.items()):
            why.append("%s: %s" % (daemon, version or "<nothing reported>"))
        why = "\n".join(why)

        for version in versions.values():
            self.assertIsNotNone(version, why)
            self.assertEqual(version == self.cluster.new_version, new, why)

    #
    # Assertions about the cluster level
    #

    @staticmethod
    def active_level(out):
        """The active level in "net clusterlevel show" output, or None."""
        m = re.search(r"^Active cluster functional level: (\S+)$", out,
                      re.M)
        return m.group(1) if m else None

    def assertClusterLevel(self, expected):
        rc, out = self.net("clusterlevel", "show")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.active_level(out), expected, out)

    def waitForClusterLevel(self, expected, timeout=10):
        """Poll until "net clusterlevel show" reports the expected level.

        Raising the level sends MSG_CLUSTER_LEVEL_UPGRADED and each smbd
        updates its cached level when it arrives, so the old level can
        still be reported for a moment.
        """
        deadline = time.time() + timeout
        while True:
            rc, out = self.net("clusterlevel", "show")
            if rc == 0 and self.active_level(out) == expected:
                return
            if time.time() >= deadline:
                self.fail("cluster level %s not reached within %ds:\n%s" %
                          (expected, timeout, out))
            time.sleep(1)

    @classmethod
    def set_active(cls, level):
        cls.active = level

    def requireLevelBump(self):
        """Skip the test if the build under test offers nothing above the
        active level.

        A release only adds a cluster functional level when a format
        shared between nodes changes.  Without one there is nothing to
        upgrade to; the rest of the rolling upgrade still runs.
        """
        if not self.new_highest > self.active:
            self.skipTest("the build under test offers no cluster "
                          "functional level above %s"
                          % format_level(self.active))

    def requireNewRanges(self):
        """Skip the test if both builds offer the same ranges.

        Then nodes on different builds do not disagree about them.
        """
        if self.new_ranges == self.stable_ranges:
            self.skipTest("the build under test offers the same cluster "
                          "functional levels as the stable build")

    def upgradeTestExpectation(self, expect):
        """What "net clusterlevel upgrade --test" has to say, and when.

        It works out the level to go to from the ranges of the process
        running it, the highest of its build: "stable" while the node
        driving the cluster runs the stable build, "mixed" and "uniform"
        while it runs the build under test, with some or with all other
        nodes still on the stable build.

        Nothing above the active level: it is already there.  Otherwise
        cluster_level_db_upgrade() refuses a mixed cluster, as it
        requires the stored ranges of all nodes to be identical, and
        reports the differing node in error_vnn.
        """
        target = (self.stable_highest if expect == "stable"
                  else self.new_highest)
        active = format_level(self.active)
        if not target > self.active:
            return (False,
                    "Already at active cluster functional level: %s"
                    % active)
        if expect == "mixed":
            return (False, "NT_STATUS_REVISION_MISMATCH")
        return (True,
                "Upgrade possible from cluster functional level "
                "%s to %s" % (active, format_level(target)))

    def assertUpgradeTest(self, expect):
        if expect == "mixed":
            self.requireNewRanges()
        want_ok, needle = self.upgradeTestExpectation(expect)
        rc, out = self.net("clusterlevel", "upgrade", "--test")
        why = "asked on %s\n%s" % (self.admin, out)
        self.assertEqual(rc == 0, want_ok, why)
        self.assertIn(needle, out, why)

    def assertUpgradeSummary(self, out, levels, why):
        """The summary line of "net clusterlevel showall".

        levels are the highest levels the nodes offer.  Only a level
        above the active one gets a line: "Upgrade possible" if every
        node offers it, "Highest supported" otherwise.
        """
        top = max(levels)
        if not top > self.active:
            self.assertNotIn("Highest supported", out, why)
            self.assertNotIn("Upgrade possible", out, why)
        elif all(level == top for level in levels):
            self.assertIn("Upgrade possible to cluster functional level: "
                          "%s" % format_level(top), out, why)
        else:
            self.assertIn("Highest supported cluster functional level: "
                          "%s" % format_level(top), out, why)

    def assertSupportedRanges(self, expect, behind=()):
        """Check what "net clusterlevel showall" reports for the nodes.

        Each node reports the ranges of the build it runs.  "stable":
        every node reports the stable build's ranges.  "mixed": the nodes
        whose pnn is in behind report the stable build's ranges, the
        others those of the build under test; without a difference
        between the builds there is nothing to tell apart.  "uniform":
        every node reports those of the build under test.
        """
        if expect == "mixed":
            self.requireNewRanges()
        rc, out = self.net("clusterlevel", "showall")
        self.assertEqual(rc, 0, out)
        why = "asked on %s\n%s" % (self.admin, out)

        nodes = parse_node_ranges(out)
        self.assertEqual(len(nodes), len(self.nodes), why)

        if expect == "stable":
            behind = nodes.keys()
        elif expect == "uniform":
            behind = ()
        elif expect != "mixed":
            self.fail("unknown expectation %r" % expect)

        for pnn, ranges in nodes.items():
            self.assertEqual(ranges,
                             self.stable_ranges if pnn in behind
                             else self.new_ranges, why)
        self.assertUpgradeSummary(
            out,
            [self.stable_highest if pnn in behind else self.new_highest
             for pnn in nodes],
            why)

    #
    # Driving the cluster forward
    #

    def upgrade_node(self, node):
        """Roll one node forward to the build under test."""
        try:
            node.install(Cluster.NEW)
        except ClusterError as e:
            self.fail(str(e))

    def cluster_level_upgrade(self, to=None):
        """Raise the level with "net clusterlevel upgrade --apply".

        It goes to the highest level of the build the node driving the
        cluster runs, to, by default the highest of the build under
        test.
        """
        if to is None:
            self.requireLevelBump()
            to = self.new_highest
        self.assertRunOk(self.admin,
                         ["net", "clusterlevel", "upgrade", "--apply"])
        self.set_active(to)

    #
    # Background load
    #

    def start_load(self, tag, node, smb=True):
        load = Load(self.cluster, node, self.workpath("load-%s.bench" % tag),
                    self.workpath("load-%s" % tag), smb=smb)
        self.loads[tag] = load
        # Wait for the first wbinfo round, unless a client fails first.
        deadline = time.time() + 30
        while (load.rounds == 0 and
               (load.bench is None or load.bench.poll() is None) and
               load.wbinfo.is_alive() and time.time() < deadline):
            time.sleep(1)
        why = load.alive()
        if why is not None:
            load.stop()
            del self.loads[tag]
            self.fail(why)

    def discard_load(self, tag):
        """Stop a load, if it is still there, without checking it, e.g.
        after a failed step, so that it doesn't run into the next one."""
        load = self.loads.pop(tag, None)
        if load is not None:
            load.stop()

    def start_cluster_load(self, tag):
        """SMB clients on every node, see samba.tests.cluster_load.

        Unlike the smbtorture load it survives a node going away, its
        clients connect to another node, so it may run across upgrades.
        """
        load = ClusterLoad(self.cluster, self.nodes,
                           self.workpath("cluster-load-%s.log" % tag),
                           "cfl_load_%s" % tag)
        self.loads[tag] = load
        deadline = time.time() + 30
        while (load.rounds() == 0 and
               load.alive(need_rounds=False) is None and
               time.time() < deadline):
            time.sleep(1)
        why = load.alive()
        if why is not None:
            load.stop()
            del self.loads[tag]
            load.write_report()
            self.fail("%s\n%s" % (why, load.report()))

    def check_cluster_load(self, tag):
        """Fail unless the clients of a cluster load are still fine and
        made progress, but leave them running."""
        load = self.loads.get(tag)
        if load is None:
            self.skipTest("the cluster load %s was not started" % tag)
        rounds = load.rounds()
        time.sleep(5)
        why = load.alive()
        if why is None and load.rounds() == rounds:
            why = "the clients made no progress"
        if why is not None:
            load.write_report()
            self.fail("%s\n%s" % (why, load.report()))

    def stop_cluster_load(self, tag):
        """Stop a cluster load and fail unless its clients were fine."""
        load = self.loads.pop(tag, None)
        if load is None:
            self.skipTest("the cluster load %s was not started" % tag)
        why = load.alive()
        load.stop()
        load.write_report()
        sys.stderr.write("cluster load %s: %s" % (tag, load.report()))
        if why is not None:
            self.fail("%s\n%s" % (why, load.report()))

    def stop_load(self, tag):
        """Stop a load and fail unless both clients were still running.

        A load that is still running shows that the node kept serving
        for the whole window.
        """
        load = self.loads.pop(tag)
        why = load.alive()
        load.stop()
        load.write_failures()
        sys.stderr.write("load %s: %s" % (tag, load.failure_report()))
        if why is not None:
            self.fail("%s\nwbinfo rounds completed: %d\n%s"
                      "--- smbtorture ---\n%s" %
                      (why, load.rounds, load.failure_report(),
                       load.tail()))

    #
    # smbcontrol, which is what the messaging formats are exercised with
    #

    def smbd_ids(self):
        """The server id of every node's smbd, as "vnn:pid"."""
        ids = []
        for node in self.nodes:
            rc, out = node.run(["smbcontrol", "smbd", "ping"])
            m = re.search(r"^PONG from pid (\S+)$", out, re.M)
            self.assertIsNotNone(m, "%s: no reply from its smbd:\n%s"
                                 % (node, out))
            ids.append(m.group(1))
        return ids

    def smbcontrol_everywhere(self, *args):
        """Run smbcontrol from every node against every node's smbd.

        Each node runs its own build, so in a mixed cluster the messages
        cross between the builds in both directions.  Yields (node, dest,
        output) for each pair.
        """
        ids = self.smbd_ids()
        for node in self.nodes:
            for dest in ids:
                rc, out = node.run(["smbcontrol", dest] + list(args))
                yield node, dest, out

    def assertSmbcontrolPing(self):
        for node, dest, out in self.smbcontrol_everywhere("ping"):
            self.assertIn("PONG from pid %s" % dest, out,
                          "%s pinging %s:\n%s" % (node, dest, out))

    def assertSmbcontrolDebug(self, level):
        rc, out = self.smbcontrol("smbd", "debug", str(level))
        self.assertEqual(rc, 0, out)

    def assertSmbcontrolDebuglevel(self):
        for node, dest, out in self.smbcontrol_everywhere("debuglevel"):
            self.assertIn("PID %s: " % dest, out,
                          "%s asking %s for its debug level:\n%s"
                          % (node, dest, out))

    def assertSmbcontrolProfile(self, command):
        rc, out = self.smbcontrol("smbd", "profile", command)
        self.assertEqual(rc, 0, out)

    def has_profiling(self, node):
        """Whether the smbd on node is built with --with-profiling-data."""
        rc, out, err = node.output("smbd -b")
        if rc != 0:
            raise ClusterError("smbd -b on %s failed:\n%s%s"
                               % (node, out, err))
        return re.search(r"^\s*WITH_PROFILE$", out, re.M) is not None

    def assertSmbcontrolProfilelevel(self):
        # Without --with-profiling-data nothing answers
        # MSG_REQ_PROFILELEVEL: profile_setup() is then profile_dummy.c.
        # So only the smbds of builds with profiling are asked.
        profiling = {dest for node, dest in zip(self.nodes, self.smbd_ids())
                     if self.has_profiling(node)}
        if not profiling:
            self.skipTest("no smbd is built with --with-profiling-data")
        for node, dest, out in self.smbcontrol_everywhere("profilelevel"):
            if dest not in profiling:
                continue
            # The reply names the pid without the vnn.
            pid = dest.split(":")[1]
            self.assertIn("on pid %s" % pid, out,
                          "%s asking %s for its profile level:\n%s"
                          % (node, dest, out))
