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

"""Open the same file from two cluster nodes running different builds.

Whichever node opens first creates the locking.tdb record; the other one
has to parse it, add its own entry and write it back, and then both have
to read the result.  With the two nodes on different Samba builds those
are two different encoders, so this covers the on disk encoding from both
sides, which a single version cluster cannot.

The record has two parts: the share_mode_data blob, which the node that
creates the record encodes, and one share entry per open.  A node that
joins an existing record only adds its entry, and
share_mode_data_ltdb_store() stores the blob unchanged unless
d->modified is set.  So a build's encoding of the blob is only tested
when that build creates the record, and the test runs both orders.

The cfl_upgrade environment starts with every node on the latest stable
build, so the test makes the cluster mixed itself: it rolls node 1
forward and leaves nodes 0 and 2 behind.  That is a cluster part way
through a rolling upgrade, which is the only time a real cluster runs two
versions at once.
"""

import json

from samba.dcerpc import security
from samba.samba3 import libsmb_samba_internal as libsmb
from samba.tests.cluster_upgrade import ClusterUpgradeTest, critical


def parse_smbstatus_json(out):
    """The JSON object in the output of smbstatus --json.

    run() returns stdout and stderr together, so skip anything printed
    before the object.
    """
    if out.startswith("{"):
        start = 0
    else:
        start = out.find("\n{")
        if start == -1:
            raise ValueError("no JSON object in:\n%s" % out)
        start += 1
    obj, _ = json.JSONDecoder().raw_decode(out, start)
    return obj


# Not read from the record: each node resolves the uid itself.
NOT_FROM_THE_RECORD = frozenset(("username",))


def comparable_open(entry, keys):
    """The fields of one open which both builds have to agree on."""
    return {k: entry[k] for k in sorted(keys)
            if k not in NOT_FROM_THE_RECORD}


class ClusterCrossNodeLockingTests(ClusterUpgradeTest):

    # The node rolled forward, and one of the two left behind.  The
    # record has to be written and read correctly by both.
    NEW = 1
    OLD = 0

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.locks = {}

    def open_from_both_nodes(self, first, second, tag):
        """Open one file from two nodes, first creating the record.

        Both opens are held while smbstatus on each node reads the record.
        """
        name = "cross_node_locking_%s.txt" % tag
        a = self.cluster.smb_conn(first)
        b = self.cluster.smb_conn(second)
        a.savefile(name, b"Hello World!\n")

        opened = []
        try:
            for conn in (a, b):
                # Read access is enough for an entry in the record.
                fnum = conn.create(
                    name,
                    DesiredAccess=security.SEC_FILE_READ_DATA,
                    ShareAccess=(libsmb.FILE_SHARE_READ |
                                 libsmb.FILE_SHARE_WRITE),
                    CreateDisposition=libsmb.FILE_OPEN)
                opened.append((conn, fnum))

            # Read the record with each node's own build: a reader which
            # cannot parse what the other build wrote shows neither node.
            # TZ=UTC, so that opened_at is printed the same way on every
            # node.
            output = {}
            for which, idx in (("new", self.NEW), ("old", self.OLD)):
                output[which] = self.nodes[idx].run(
                    ["smbstatus", "--locks", "--json"], env={"TZ": "UTC"})
        finally:
            for conn, fnum in opened:
                conn.close(fnum)
            a.unlink(name)

        locks = {}
        for which, what in (("new", "build under test"),
                            ("old", "stable build")):
            rc, out = output[which]
            self.assertEqual(rc, 0,
                             "the %s smbstatus failed:\n%s" % (what, out))
            try:
                locks[which] = parse_smbstatus_json(out)
            except ValueError as e:
                self.fail("the %s smbstatus printed no JSON: %s\n%s" %
                          (what, e, out))
        type(self).locks[tag] = locks

    def opens_of(self, tag, which):
        """The opens of the test file, as one of the builds read them."""
        name = "cross_node_locking_%s.txt" % tag
        if tag not in self.locks:
            self.skipTest("the %s record was not created" % tag)
        status = self.locks[tag][which]
        for entry in status.get("open_files", {}).values():
            if entry.get("filename") == name:
                return entry.get("opens", {})
        return {}

    def assertRecordReadable(self, tag, which):
        """Both nodes appear in the record, as read by one of the builds.

        The record has to hold an open from each node and both builds
        have to read it.  A reader which cannot parse the record shows
        neither node, and a writer which loses the other node's entry
        shows one, so both fail here; assertRecordReadTheSame() then
        compares what the two builds read.
        """
        what = {"new": "build under test",
                "old": "stable build"}[which]
        name = "cross_node_locking_%s.txt" % tag
        # The two orders are independent records, so a failure in one
        # only skips its own checks.
        opens = self.opens_of(tag, which)
        dump = json.dumps(self.locks[tag][which], indent=1, sort_keys=True)

        seen = {o["server_id"]["vnn"] for o in opens.values()}
        for want in (self.NEW, self.OLD):
            self.assertIn(str(want), seen,
                          "the %s smbstatus has no node %d entry for %s, "
                          "nodes seen: %s\n%s" %
                          (what, want, name, sorted(seen) or "none", dump))

    def assertRecordReadTheSame(self, tag):
        """Both builds read the same opens from the record.

        A build which misinterprets a field of the other build's entries
        still shows both nodes, so compare what they read.  Only the
        fields both builds print are compared, a newer smbstatus may
        print more.
        """
        new = self.opens_of(tag, "new")
        old = self.opens_of(tag, "old")
        self.assertEqual(sorted(new), sorted(old),
                         "the builds see different opens in the %s "
                         "record" % tag)
        for key in sorted(new):
            keys = set(new[key]) & set(old[key])
            self.assertEqual(comparable_open(new[key], keys),
                             comparable_open(old[key], keys),
                             "the builds read the open %s in the %s "
                             "record differently" % (key, tag))

    #
    # Make the cluster mixed: node NEW forward, the others left behind.
    #

    @critical
    def test_100_upgrade_the_new_node(self):
        self.upgrade_node(self.nodes[self.NEW])

    @critical
    def test_101_the_new_node_runs_the_build_under_test(self):
        self.assertNodeBuild(self.nodes[self.NEW], new=True)

    @critical
    def test_102_the_old_node_still_runs_the_stable_build(self):
        self.assertNodeBuild(self.nodes[self.OLD], new=False)

    #
    # The build under test creates the record, the stable build joins it
    #

    def test_200_the_new_node_creates_the_record(self):
        self.open_from_both_nodes(self.nodes[self.NEW], self.nodes[self.OLD],
                                  "newfirst")

    def test_201_the_build_under_test_reads_the_newfirst_record(self):
        self.assertRecordReadable("newfirst", "new")

    def test_202_the_stable_build_reads_the_newfirst_record(self):
        self.assertRecordReadable("newfirst", "old")

    def test_203_both_builds_read_the_same_newfirst_record(self):
        self.assertRecordReadTheSame("newfirst")

    #
    # The stable build creates the record, the build under test joins it
    #

    def test_300_the_old_node_creates_the_record(self):
        self.open_from_both_nodes(self.nodes[self.OLD], self.nodes[self.NEW],
                                  "oldfirst")

    def test_301_the_build_under_test_reads_the_oldfirst_record(self):
        self.assertRecordReadable("oldfirst", "new")

    def test_302_the_stable_build_reads_the_oldfirst_record(self):
        self.assertRecordReadable("oldfirst", "old")

    def test_303_both_builds_read_the_same_oldfirst_record(self):
        self.assertRecordReadTheSame("oldfirst")
