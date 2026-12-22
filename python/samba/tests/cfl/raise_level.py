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

"""Raising the cluster functional level of the build under test.

Only the build under test is involved: every node runs it, and the test
raises the level from each level below the highest one that build
offers, see lower_levels() in samba.tests.cluster_levels.  "net
clusterlevel upgrade" always raises to the highest level, so these are
all the raises a cluster running this build can see, e.g. from 1.0 and
from 2.0 to 3.0.

For each of them:

 1. Reset the cluster with every node on the build under test and the
    starting level stored before any Samba process runs, see
    Cluster.reset(), as on a cluster set up by older releases.
 2. Check the cluster is at that level, "net clusterlevel upgrade
    --test" and "showall" offer the highest one, smbcontrol reaches
    every node and every node serves SMB.
 3. Raise the level with "net clusterlevel upgrade --apply", with an
    smbtorture benchmark and a wbinfo loop running against node 1, see
    Load in samba.tests.cluster_upgrade.
 4. Check the same at the highest level, and that the load survived
    the level change.

Each starting level gets a freshly reset cluster rather than one whose
level was lowered again, so no process ever ran above it.  A build which
offers only one level has nothing to raise, and the test is skipped.
"""

from samba.tests.cluster import Cluster, ClusterError
from samba.tests.cluster_levels import (
    format_level,
    highest_level,
    lower_levels,
)
from samba.tests.cluster_upgrade import ClusterUpgradeTest


class RaiseLevelTests(ClusterUpgradeTest):

    def test_200_raise_from_each_lower_level(self):
        highest = highest_level(self.new_ranges)
        starts = lower_levels(self.new_ranges, highest)
        if not starts:
            self.skipTest("the build under test offers only %s"
                          % format_level(highest))

        for start in starts:
            with self.subTest(start=format_level(start)):
                self.raise_level(start, highest)

    def raise_level(self, start, highest):
        start_level = format_level(start)
        highest_level_str = format_level(highest)

        try:
            self.cluster.reset(build=Cluster.NEW, level=start)
        except ClusterError as e:
            self.fail(str(e))
        for node in self.nodes:
            self.assertNodeBuild(node, new=True)
        self.waitForClusterLevel(start_level)

        rc, out = self.net("clusterlevel", "upgrade", "--test")
        self.assertEqual(rc, 0, out)
        self.assertIn("Upgrade possible from cluster functional level "
                      "%s to %s" % (start_level, highest_level_str), out)

        rc, out = self.net("clusterlevel", "showall")
        self.assertEqual(rc, 0, out)
        self.assertIn("Upgrade possible to cluster functional level: %s"
                      % highest_level_str, out)

        self.assertServingEverywhere()

        tag = "raise-from-%s" % start_level
        self.start_load(tag, self.nodes[1])
        try:
            self.assertRunOk(self.admin,
                             ["net", "clusterlevel", "upgrade", "--apply"])
            self.waitForClusterLevel(highest_level_str)
            self.assertClusterLevel(highest_level_str)

            rc, out = self.net("clusterlevel", "upgrade", "--test")
            self.assertNotEqual(rc, 0, out)
            self.assertIn("Already at active cluster functional level: %s"
                          % highest_level_str, out)

            self.assertServingEverywhere()

            # The load kept going through the level change.
            self.stop_load(tag)
        finally:
            self.discard_load(tag)

    def assertServingEverywhere(self):
        self.assertSmbcontrolPing()
        self.assertSmbcontrolDebuglevel()
        for node in self.nodes:
            self.assertSmbService(node)
