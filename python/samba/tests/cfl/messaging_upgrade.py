# Unix SMB/CIFS implementation.
# Copyright (C) Shachar Sharon <ssharon@redhat.com> 2026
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

"""Cluster messaging test across cluster functional level upgrades.

Verifies that messaging (smbcontrol, ping/pong, debug level, profile,
configuration reloads, pool usage, etc.) works reliably across cluster
nodes at cluster functional level 1.0 (legacy messaging), and continues
working seamlessly after raising the cluster functional level to 2.0
(NDR-encoded messaging format).
"""

from samba.tests.cluster import Cluster, ClusterError
from samba.tests.cluster_levels import (
    format_level,
    highest_level,
    lower_levels,
    parse_level,
)
from samba.tests.cluster_upgrade import ClusterUpgradeTest, critical


class MessagingUpgradeTests(ClusterUpgradeTest):

    def verify_messaging_on_node(self, node, expected_debug=1):
        """Verify various smbcontrol commands against a specific node."""
        # 1. Ping / Pong
        rc, out = node.run(["smbcontrol", "smbd", "ping"])
        self.assertEqual(rc, 0, "%s smbcontrol ping failed: %s" % (node, out))
        self.assertIn("PONG", out, "%s expected PONG in output: %s" % (node, out))

        # 2. Set and query debug level
        rc, out = node.run(["smbcontrol", "smbd", "debug", "5"])
        self.assertEqual(rc, 0, "%s smbcontrol debug 5 failed: %s" % (node, out))

        rc, out = node.run(["smbcontrol", "smbd", "debuglevel"])
        self.assertEqual(rc, 0, "%s smbcontrol debuglevel failed: %s" % (node, out))
        self.assertIn("all:5", out, "%s expected all:5 in output: %s" % (node, out))

        # Restore debug level
        rc, out = node.run(["smbcontrol", "smbd", "debug", str(expected_debug)])
        self.assertEqual(rc, 0, "%s restore debuglevel failed: %s" % (node, out))

        # 3. Profile level
        rc, out = node.run(["smbcontrol", "smbd", "profilelevel", "off"])
        self.assertEqual(rc, 0, "%s smbcontrol profilelevel off failed: %s" % (node, out))

        # 4. Reload config
        rc, out = node.run(["smbcontrol", "smbd", "reload-config"])
        self.assertEqual(rc, 0, "%s smbcontrol reload-config failed: %s" % (node, out))

        # 5. Pool usage
        rc, out = node.run(["smbcontrol", "smbd", "pool-usage"])
        self.assertEqual(rc, 0, "%s smbcontrol pool-usage failed: %s" % (node, out))

        # 6. Number of children
        rc, out = node.run(["smbcontrol", "smbd", "num-children"])
        self.assertEqual(rc, 0, "%s smbcontrol num-children failed: %s" % (node, out))

    def verify_cluster_messaging_and_service(self):
        """Verify messaging commands and SMB file I/O on all nodes."""
        for node in self.nodes:
            self.verify_messaging_on_node(node)
        self.assertServingEverywhere()

    @critical
    def test_messaging_across_level_upgrade(self):
        highest = highest_level(self.new_ranges)
        starts = lower_levels(self.new_ranges, highest)
        if not starts:
            self.skipTest("the build under test offers only %s"
                          % format_level(highest))

        start = parse_level("1.0") if (1, 0) in starts else starts[0]
        start_level_str = format_level(start)
        highest_level_str = format_level(highest)

        # Step 1: Start cluster at legacy level (1.0)
        try:
            self.cluster.reset(build=Cluster.NEW, level=start)
        except ClusterError as e:
            self.fail(str(e))

        for node in self.nodes:
            self.assertNodeBuild(node, new=True)
        self.waitForClusterLevel(start_level_str)

        # Verify legacy messaging
        self.verify_cluster_messaging_and_service()

        # Step 2: Upgrade cluster functional level to 2.0+ (NDR messaging)
        self.assertRunOk(self.admin,
                         ["net", "clusterlevel", "upgrade", "--apply"])
        self.waitForClusterLevel(highest_level_str)
        self.assertClusterLevel(highest_level_str)

        # Step 3: Verify NDR messaging at upgraded level
        self.verify_cluster_messaging_and_service()
