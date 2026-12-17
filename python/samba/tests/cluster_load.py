# Unix SMB/CIFS implementation.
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

"""SMB load over all nodes of a cluster, with the Python bindings.

The smbtorture load of samba.tests.cluster_upgrade runs against one node,
so the records it uses stay on that node. ClusterLoad runs clients
against every node, on the same files, so that the share mode and byte
range lock records of these files move between the nodes, and in a
mixed cluster between the builds.

Each client opens one of the shared files, takes an exclusive byte range
lock on a region only it uses, writes it, reads it back, unlocks and
closes. When its node goes away, e.g. because it is drained for an
upgrade, the connection breaks and the client connects to the next
node, so a node may be taken down while the load runs. Every reconnect
and every other failure is recorded with a timestamp.

The clients only need the Python bindings of the build under test on
the machine running the tests, nothing on the nodes.
"""

import datetime
import threading
import time

from samba import NTSTATUSError, ntstatus
from samba.dcerpc.security import SEC_FILE_READ_DATA, SEC_FILE_WRITE_DATA
from samba.samba3.libsmb_samba_internal import (
    FILE_OPEN_IF,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    SMB2_LOCK_FLAG_EXCLUSIVE,
    SMB2_LOCK_FLAG_FAIL_IMMEDIATELY,
    SMB2_LOCK_FLAG_UNLOCK,
)

# A connection that broke, or a node that doesn't accept connections:
# the client goes to the next node.
CONNECTION_ERRORS = frozenset((
    ntstatus.NT_STATUS_CONNECTION_ABORTED,
    ntstatus.NT_STATUS_CONNECTION_DISCONNECTED,
    ntstatus.NT_STATUS_CONNECTION_REFUSED,
    ntstatus.NT_STATUS_CONNECTION_RESET,
    ntstatus.NT_STATUS_END_OF_FILE,
    ntstatus.NT_STATUS_HOST_UNREACHABLE,
    ntstatus.NT_STATUS_INVALID_NETWORK_RESPONSE,
    ntstatus.NT_STATUS_NETWORK_NAME_DELETED,
    ntstatus.NT_STATUS_NETWORK_UNREACHABLE,
    ntstatus.NT_STATUS_PIPE_BROKEN,
    ntstatus.NT_STATUS_PORT_UNREACHABLE,
    ntstatus.NT_STATUS_USER_SESSION_DELETED,
))

# The byte range lock of a client is still held by its lost
# connection, see LoadClient.reconnected_at.
LOCK_CONFLICTS = frozenset((
    ntstatus.NT_STATUS_FILE_LOCK_CONFLICT,
    ntstatus.NT_STATUS_LOCK_NOT_GRANTED,
))

FILE_SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def status_name(status):
    for name in dir(ntstatus):
        if name.startswith("NT_STATUS_") and \
           getattr(ntstatus, name) == status:
            return name
    return "0x%08x" % (status & 0xffffffff)


class LoadClient:
    """One client of a ClusterLoad, running in its own thread."""

    def __init__(self, load, idx, first_node):
        self.load = load
        self.idx = idx
        self.node_idx = first_node
        self.node = None
        self.conn = None
        self.rounds = 0
        self.reconnects = 0
        self.last_progress = time.time()
        # Time of the last connection loss, None while connected.
        self.disconnected_since = None
        # When the client connected again after losing a connection:
        # until the old connection's smbd noticed, its open may still
        # hold the byte range lock.
        self.reconnected_at = None
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def __str__(self):
        return "client %d" % self.idx

    def _connect(self):
        """Connect to the current node, or move on to the next one."""
        nodes = self.load.nodes
        node = nodes[self.node_idx % len(nodes)]
        try:
            conn = self.load.cluster.smb_conn(node, multi_threaded=True)
            conn.settimeout(self.load.TIMEOUT_MSECS)
        except NTSTATUSError as e:
            if e.args[0] not in CONNECTION_ERRORS:
                raise
            self.load.event(self, node, "connect failed: %s"
                            % status_name(e.args[0]))
            self.node_idx += 1
            return False
        self.conn = conn
        self.node = node
        # The stall check starts again: until the next round, the client
        # may still wait for its lock, see reconnected_at.
        self.last_progress = time.time()
        if self.disconnected_since is not None:
            self.load.event(self, node, "reconnected after %.1fs"
                            % (time.time() - self.disconnected_since))
            self.reconnected_at = time.time()
        self.disconnected_since = None
        return True

    def _disconnected(self, status):
        self.load.event(self, self.node, "connection lost: %s"
                        % status_name(status))
        self.reconnects += 1
        self.conn = None
        self.node = None
        self.node_idx += 1
        self.disconnected_since = time.time()

    def _round(self):
        load = self.load
        conn = self.conn
        name = load.path("file%02d" % (self.rounds % load.num_files))
        offset = self.idx * load.REGION
        data = ("%08d:%08d:" % (self.idx, self.rounds)).encode()
        data = data.ljust(load.REGION, b".")

        fnum = conn.create(name,
                           DesiredAccess=(SEC_FILE_READ_DATA |
                                          SEC_FILE_WRITE_DATA),
                           ShareAccess=FILE_SHARE_ALL,
                           CreateDisposition=FILE_OPEN_IF)
        try:
            conn.lock(fnum, [(offset, load.REGION,
                              SMB2_LOCK_FLAG_EXCLUSIVE |
                              SMB2_LOCK_FLAG_FAIL_IMMEDIATELY)])
            conn.write(fnum, data, offset)
            back = conn.read(fnum, offset, load.REGION)
            if back != data:
                raise AssertionError(
                    "read back %r instead of %r from %s"
                    % (back[:24], data[:24], name))
            conn.lock(fnum, [(offset, load.REGION, SMB2_LOCK_FLAG_UNLOCK)])
        finally:
            conn.close(fnum)

    def _run(self):
        try:
            self._loop()
        finally:
            # Free the connection in this thread: a multi threaded
            # libsmb.Conn joins its own thread when it is freed, which
            # hangs if that happens while the interpreter shuts down.
            self.conn = None

    def _loop(self):
        load = self.load
        while not load.stopping.is_set():
            try:
                if self.conn is None:
                    if not self._connect():
                        if (self.disconnected_since is not None and
                            time.time() - self.disconnected_since >
                                load.RECONNECT_TIMEOUT):
                            self.error = ("%s found no node to connect to "
                                          "for %ds" % (self,
                                                       load.RECONNECT_TIMEOUT))
                            return
                        load.stopping.wait(1)
                        continue
                self._round()
                self.rounds += 1
                self.last_progress = time.time()
            except NTSTATUSError as e:
                if self.conn is not None and e.args[0] in CONNECTION_ERRORS:
                    self._disconnected(e.args[0])
                    continue
                if (e.args[0] in LOCK_CONFLICTS and
                    self.reconnected_at is not None and
                    time.time() - self.reconnected_at <
                        load.LOCK_GRACE):
                    # The open of the lost connection still holds
                    # the lock, see reconnected_at.
                    load.event(self, self.node, "lock still held "
                               "by the lost connection: %s"
                               % status_name(e.args[0]))
                    load.stopping.wait(1)
                    continue
                self.error = ("%s on %s failed: %s %s"
                              % (self, self.node, status_name(e.args[0]),
                                 e.args[1] if len(e.args) > 1 else ""))
                load.event(self, self.node, "failed: %s"
                           % status_name(e.args[0]))
                return
            except Exception as e:
                self.error = "%s on %s failed: %r" % (self, self.node, e)
                load.event(self, self.node, "failed: %r" % e)
                return
            load.stopping.wait(load.PAUSE)


class ClusterLoad:
    """SMB clients on all nodes, on files shared between them."""

    # Each client has a region of its own in every file.
    REGION = 64
    # Between the rounds of a client, in seconds.
    PAUSE = 0.05
    # A recovery may stall a request for a while, see the smbtorture
    # load, which uses the same limit.
    TIMEOUT_MSECS = 60000
    # How long a client may take to find a node again.
    RECONNECT_TIMEOUT = 300
    # How long a connected client may make no progress.
    STALL_TIMEOUT = 120
    # How long after a reconnect the lost connection may still hold the
    # client's byte range lock.
    LOCK_GRACE = 120

    def __init__(self, cluster, nodes, logpath, dirname,
                 clients_per_node=2, num_files=8):
        self.cluster = cluster
        self.nodes = list(nodes)
        self.logpath = logpath
        self.dirname = dirname
        self.num_files = num_files
        self.stopping = threading.Event()
        self.lock = threading.Lock()
        # (UTC timestamp, client, node, what)
        self.events = []

        conn = cluster.smb_conn(self.nodes[0])
        try:
            conn.mkdir(dirname)
        except NTSTATUSError as e:
            if e.args[0] != ntstatus.NT_STATUS_OBJECT_NAME_COLLISION:
                raise

        self.clients = [LoadClient(self, i, i % len(self.nodes))
                        for i in range(clients_per_node * len(self.nodes))]
        for client in self.clients:
            client.thread.start()

    def path(self, name):
        return "%s\\%s" % (self.dirname, name)

    def event(self, client, node, what):
        with self.lock:
            self.events.append((now(), str(client), str(node), what))

    def rounds(self):
        return sum(c.rounds for c in self.clients)

    def alive(self, need_rounds=True):
        """Why the load is not running fine, or None if it is.

        need_rounds=False while waiting for the first rounds.
        """
        t = time.time()
        for c in self.clients:
            if c.error is not None:
                return c.error
            if not c.thread.is_alive():
                return "%s stopped" % c
            if c.conn is not None and \
               t - c.last_progress > self.STALL_TIMEOUT:
                return ("%s on %s made no progress for %ds"
                        % (c, c.node, t - c.last_progress))
        if need_rounds and self.rounds() == 0:
            return "the clients completed no rounds"
        return None

    def stop(self):
        self.stopping.set()
        for c in self.clients:
            c.thread.join(timeout=self.TIMEOUT_MSECS / 1000 + 30)

    def report(self):
        lines = ["%d clients on %d nodes, %d rounds, %d reconnects"
                 % (len(self.clients), len(self.nodes), self.rounds(),
                    sum(c.reconnects for c in self.clients))]
        lines += ["  %s: %d rounds, %d reconnects%s"
                  % (c, c.rounds, c.reconnects,
                     ", %s" % c.error if c.error else "")
                  for c in self.clients]
        with self.lock:
            lines += ["  %s %s on %s: %s" % e for e in self.events]
        return "\n".join(lines) + "\n"

    def write_report(self):
        try:
            with open(self.logpath, "w") as f:
                f.write(self.report())
        except OSError:
            pass
