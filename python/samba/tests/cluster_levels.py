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

"""Cluster functional levels, for the cluster tests.

Levels are (major, minor) tuples and ranges (major, minor_min,
minor_max) tuples, as "net clusterlevel" reports them.  Nothing here
needs the Samba bindings, so source3/selftest/tests.py can use it to
plan the tests.
"""

import re
import struct
import time

# One supported range, "major.minor_min -> major.minor_max".
RANGE = r"(\d+)\.(\d+)\s*->\s*\d+\.(\d+)"

def parse_ranges(out):
    """The ranges in "net clusterlevel features" output, highest first.

    It prints one "      2.0 -> 2.0" line per supported range under a
    "Cluster Functional Levels:" heading.  Each range is returned as a
    (major, minor_min, minor_max) tuple.
    """
    return [tuple(int(g) for g in m.groups())
            for m in re.finditer(r"^\s+%s\s*$" % RANGE, out, re.M)]


def parse_node_ranges(out):
    """The ranges of each node in "net clusterlevel showall" output.

    A dict from pnn to a list of ranges as returned by parse_ranges().
    Each node is printed as "Node[N] supported_ranges[M]", followed by
    one "    supported_range: 2.0 -> 2.0" line per range.
    """
    nodes = {}
    ranges = None
    for line in out.splitlines():
        m = re.match(r"^Node\[(\d+)\] supported_ranges\[\d+\]$", line)
        if m:
            ranges = nodes.setdefault(int(m.group(1)), [])
            continue
        m = re.match(r"^\s+supported_range: %s$" % RANGE, line)
        if m and ranges is not None:
            ranges.append(tuple(int(g) for g in m.groups()))
    return nodes


def highest_level(ranges):
    """The highest level in ranges, as a (major, minor) tuple.

    Ranges are listed highest first, and a range covers minor_min to
    minor_max of its major level.
    """
    major, _, minor_max = ranges[0]
    return (major, minor_max)


def format_level(level):
    """A (major, minor) level as "net clusterlevel" prints it."""
    return "%d.%d" % level


def common_ranges(a, b):
    """The ranges both a and b cover, highest first.

    A range only overlaps another of the same major level.
    """
    common = []
    for major, a_min, a_max in a:
        for b_major, b_min, b_max in b:
            if b_major != major:
                continue
            lo = max(a_min, b_min)
            hi = min(a_max, b_max)
            if lo <= hi:
                common.append((major, lo, hi))
    return sorted(common, reverse=True)


def lowest_level(ranges):
    """The lowest level in ranges, as a (major, minor) tuple."""
    return min((major, minor_min) for major, minor_min, _ in ranges)


def range_edges(ranges):
    """The lowest and highest level of each range, lowest first."""
    levels = set()
    for major, minor_min, minor_max in ranges:
        levels.add((major, minor_min))
        levels.add((major, minor_max))
    return sorted(levels)


def lower_levels(ranges, below):
    """The edges of ranges below the level below, lowest first.

    The levels a cluster can be at before it is raised to below: a raise
    always goes to the highest level, so these are the starting points
    worth testing.
    """
    return [level for level in range_edges(ranges) if level < below]


# The persistent database with the active cluster functional level, and
# the key of the record holding it, see cluster_level.idl.
CLUSTER_LEVEL_DB = "cluster_level.tdb"
CLUSTER_LEVEL_GLOBAL_KEY = b"CLUSTER_LEVEL_GLOBAL"


def pack_cluster_level_global(level, now=None):
    """struct cluster_level_globalB holding level, as NDR.

    CLUSTER_LEVEL_DB_VERSION_1, the union arm of that version, the
    update time as a timeval and the level, see the description of
    "ctdb pstore" in cluster_level.idl.  The test process does not open
    the database itself, see samba.tests.cluster_upgrade, so this goes
    through the ctdb tool.
    """
    if now is None:
        now = time.time()
    sec = int(now)
    usec = int((now - sec) * 1000000)
    major, minor = level
    return struct.pack("<IIqIII", 1, 1, sec, usec, major, minor)


def parse_level(text):
    """A level as "net clusterlevel" prints it, e.g. "1.0", as a tuple."""
    m = re.fullmatch(r"(\d+)\.(\d+)", text.strip())
    if m is None:
        raise ValueError("not a cluster functional level: %r" % text)
    return (int(m.group(1)), int(m.group(2)))


def supports(ranges, level):
    """Whether one of ranges covers level."""
    major, minor = level
    return any(r_major == major and r_min <= minor <= r_max
               for r_major, r_min, r_max in ranges)


def rolling_upgrade_combinations(stable_ranges, new_ranges):
    """How a rolling upgrade from the stable build can go.

    A list of (start, raise_on_stable) tuples, lowest start first.  The
    cluster starts at start, every level both builds support at the
    edge of a range, see lower_levels().  With raise_on_stable the level
    is raised with the stable build before the upgrade, which goes to
    the highest level of the stable build, so that has to be a level
    the build under test supports as well.  After the upgrade the level
    is raised with the build under test.
    """
    common = common_ranges(stable_ranges, new_ranges)
    if not common:
        return []
    stable_highest = highest_level(stable_ranges)
    combinations = []
    for start in range_edges(common):
        combinations.append((start, False))
        if start < stable_highest and supports(new_ranges, stable_highest):
            combinations.append((start, True))
    return combinations
