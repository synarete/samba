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

"""Run the cluster tests against a real cluster, outside of selftest.

Installed, run it as samba-cluster-tests, which knows where the Python
modules of its build are installed, or as

    python3 -m samba.tests.cluster_run

if they are in Python's default path. From a developer build, e.g.
after "./configure.developer && make -j", from the top directory:

    bin/samba-cluster-tests

The cluster, and the helpers which install the builds, start and stop
the services and reset the cluster, are described by the SAMBA_CLUSTER_*
variables, see samba.tests.cluster.  smbtorture comes from the
build tree, $PATH or SAMBA_CLUSTER_SMBTORTURE, see
Cluster.client_binary().

Each test module gets the cluster reset before it runs.  The rolling
upgrade starts at the lowest level both builds support, or at
SAMBA_CLUSTER_START_LEVEL, see samba.tests.cfl.rolling_upgrade.
"""

import argparse
import os
import sys
import unittest

# By the names selftest gives the testsuites.
TESTS = [
    "samba.tests.cfl.rolling_upgrade",
    "samba.tests.cfl.cross_node_locking",
    "samba.tests.cfl.raise_level",
    "samba.tests.cfl.messaging_upgrade",
]


def main(argv=None, prog="python3 -m samba.tests.cluster_run"):
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Run the cluster tests against the cluster the "
                    "SAMBA_CLUSTER_* variables describe.  This wipes "
                    "the cluster.")
    parser.add_argument("tests", nargs="*", metavar="TESTSUITE",
                        help="%s; all by default" % ", ".join(TESTS))
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="list every test as it runs")
    opts = parser.parse_args(argv)
    unknown = [t for t in opts.tests if t not in TESTS]
    if unknown:
        parser.error("unknown testsuite: %s" % ", ".join(unknown))

    # Cluster.setup() checks this as well, but say so before loading
    # anything.
    if os.environ.get("SAMBA_CLUSTER_DESTRUCTIVE") != "yes":
        parser.error("the tests reinstall and reset every node, set "
                     "SAMBA_CLUSTER_DESTRUCTIVE=yes if you really want "
                     "that")

    suite = unittest.defaultTestLoader.loadTestsFromNames(opts.tests or TESTS)
    result = unittest.TextTestRunner(verbosity=2 if opts.verbose else 1,
                                     buffer=False).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
