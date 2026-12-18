# Testing rolling upgrades of a Samba/ctdb cluster: a howto for vendors

This describes how to run Samba's cluster upgrade tests against your own
cluster with your own packages. The same tests run in Samba's selftest
against a simulated three node cluster (the `cfl_upgrade` environment);
here they drive real machines.

**The tests are destructive.** They install packages over whatever is
there, wipe the cluster's state and join the cluster to a domain. Only
point them at a cluster you are willing to lose.

## What is tested

- **Rolling upgrade under load** (`samba.tests.cfl.rolling_upgrade`):
  all nodes start on the stable build, nodes are drained and upgraded
  one by one to the new build while an SMB benchmark and a `wbinfo` loop
  keep running against a node that is not being upgraded, the load is
  moved before the last node is upgraded, then the cluster functional
  level is raised. While the builds are mixed, `smbcontrol` messages
  between every pair of nodes are checked, and `net clusterlevel
  upgrade` has to refuse to raise the level.
  At the same time SMB clients run on every node, on the same files:
  each opens a shared file, takes a byte range lock on a region of its
  own, writes, reads back and closes, so the share mode and byte range
  lock records move between the nodes, and between the builds while
  they are mixed. When a client's node is drained for its upgrade, the
  connection breaks and the client connects to the next node, so this
  load runs across all upgrades and the level change. Every lost
  connection and reconnect is recorded with a timestamp, any other
  error fails the test.
- **Cross node locking** (`samba.tests.cfl.cross_node_locking`): the same
  file opened from a node of each build, in both orders, and both builds
  have to read the same opens with `smbstatus --locks --json`.
- **Raising the cluster level** (`samba.tests.cfl.raise_level`): only the
  new build, from each lower level it supports to the highest, under load.

Every failed `wbinfo` call of the load is recorded with a timestamp and
fails the test.

## What runs where

| Where | Needs |
|---|---|
| **Nodes** (three) | Your Samba and ctdb packages of the build installed at the time, nothing else: the tests call `net`, `smbcontrol`, `smbstatus`, `wbinfo`, `testparm`, `ctdb` and `smbd -b` on the node over ssh. No Python bindings, no smbtorture. |
| **Test client** (one more machine) | The tests and the Python bindings of the **new** build (`samba.tests.cluster*`, `samba.samba3.libsmb_samba_internal`) and `smbtorture` of the new build, and `samba-cluster-tests` to run them, either from a build tree or from packages (e.g. a `python3-samba-test` package). ssh to the nodes as root, SMB to the nodes, the three helper scripts below. |

The test client is not part of the cluster; it doesn't need ctdb or a
cluster filesystem. Its build doesn't need cluster support either: the
clients there never connect to ctdbd, everything that needs ctdb runs
on the nodes over ssh, including the provisioning of the offline join.
`--without-ad-dc` is fine on the client and on the nodes, and so is
`--without-json` on the client, but not on the nodes, see below. The nodes
don't need Python at all, a build with `--without-ad-dc
--disable-python` is enough there, as the tests only call C tools on
them. The test client needs a build with Python, it may be a separate
build or package set.

## What the cluster needs

- Three nodes with ctdb configured (nodes file, recovery lock or
  cluster lock helper), a cluster filesystem mounted on all of them,
  and an Active Directory domain the cluster can join.
- **Addresses:** the test client reaches each node over ssh by the
  name or address in `SAMBA_CLUSTER_NODES`. The SMB clients connect to
  the same names, or to the ones in `SAMBA_CLUSTER_SMB_ADDRESSES` (one
  for each node, in the same order), e.g. when ssh goes over a
  management network and SMB is served on static addresses of the
  nodes. These SMB addresses have to stay with their node (static,
  non-movable addresses), the tests expect to reach that node there.
  smbd has to accept SMB connections on them, so with
  `bind interfaces only = yes` they have to be in `interfaces`.
- **Public addresses** (ctdb `public_addresses`) may exist, the tests
  don't need them and don't use them yet. ctdb moves them as usual when
  the tests drain a node (`ctdb disable`, `ctdb stop`) and when it
  comes back.
- The stable and the new build as packages, e.g. RPMs or debs of your
  current release and of the release you want to upgrade to. Both have
  to be cluster enabled builds.
- **JSON support:** `samba.tests.cfl.cross_node_locking` reads the opens
  with `smbstatus --locks --json`, so both builds need JSON support on the
  nodes. That's the default, `--with-json` needs
  `jansson-devel`/`libjansson-dev`; a build configured with
  `--without-json` only prints "JSON support not available, please
  install lib Jansson" for `--json`.
- **Profiling:** the rolling upgrade asks each smbd for its profile
  level with `smbcontrol profilelevel`. Only a build configured with
  `--with-profiling-data` answers, the check is skipped for nodes whose
  `smbd -b` has no `WITH_PROFILE`.

## The three helpers

The tests know nothing about your packaging. They call three commands,
which run on the test client, with the node as `SAMBA_CLUSTER_NODES`
names it:

    $SAMBA_CLUSTER_UPGRADE_PACKAGES <node> <stable|new>
    $SAMBA_CLUSTER_START_SERVICES   <node> <ctdb|samba>
    $SAMBA_CLUSTER_STOP_SERVICES    <node> <ctdb|samba>
    $SAMBA_CLUSTER_RESET_HOOK       <node> <node> <node>

Each may carry arguments (it's split like a shell would), and anything
other than exit code 0 fails the run with the command's output.

**Installing a build** has to leave the packages of that build on the
node, also going back from the new build to the stable one. The node's
services are stopped while it runs. For example, with the RPMs of each
build in a directory on the test client:

    #!/bin/sh
    # upgrade-packages <node> <stable|new>
    set -e
    node="$1"
    rpms="/srv/rpms/$2"
    tmp=$(ssh -o BatchMode=yes "root@$node" mktemp -d)
    trap 'ssh -o BatchMode=yes "root@$node" rm -rf "$tmp"' EXIT
    scp -o BatchMode=yes "$rpms"/*.rpm "root@$node:$tmp/"
    ssh -o BatchMode=yes "root@$node" \
        rpm -Uvh --force --oldpackage "$tmp/*.rpm"

**Starting and stopping services:** "ctdb" is ctdb, "samba" all Samba
daemons your packages run next to ctdb (e.g. smb and winbind, in the
order they need). Samba is always stopped
before ctdb and started after it. Stopping has to succeed for services
that aren't installed yet. With systemd:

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
            ! systemctl cat \$u >/dev/null 2>&1 ||
            systemctl stop \$u || exit
        done"

Samba has to run next to ctdb, not from ctdb's event scripts (the tests
start and stop it themselves), and none of the services needs to be
enabled at boot.

### Examples for some distributions

The service names differ between distributions:

| Distribution | ctdb | samba (stop order) |
|---|---|---|
| RHEL 9/10, Fedora | `ctdb` | `smb winbind` |
| SLES 15/16, openSUSE | `ctdb` | `smb nmb winbind` |
| Ubuntu 24.04/26.04, Debian | `ctdb` | `smbd nmbd winbind` |

Start them in the reverse order, e.g. `winbind smb` on RHEL. A generic
pair of helpers, with the unit names in one place:

    #!/bin/sh
    # services <start|stop> <node> <ctdb|samba>
    # call it as "services start" and "services stop" in
    # SAMBA_CLUSTER_START_SERVICES and SAMBA_CLUSTER_STOP_SERVICES
    action="$1"; node="$2"; what="$3"
    # RHEL:   SAMBA_UNITS="smb winbind"
    # SLES:   SAMBA_UNITS="smb nmb winbind"
    # Ubuntu: SAMBA_UNITS="smbd nmbd winbind"
    SAMBA_UNITS="${SAMBA_UNITS:-smb winbind}"
    case "$what" in
    ctdb) units="ctdb" ;;
    samba) units="$SAMBA_UNITS" ;;
    *) exit 1 ;;
    esac
    if [ "$action" = start ]; then
        # reverse order for starting
        rev=""; for u in $units; do rev="$u $rev"; done
        exec ssh -o BatchMode=yes "root@$node" systemctl start $rev
    fi
    exec ssh -o BatchMode=yes "root@$node" "
        for u in $units; do
            ! systemctl cat \$u >/dev/null 2>&1 ||
            systemctl stop \$u || exit
        done"

Installing a build has to work in both directions, so the package
manager has to allow downgrades. With the packages of each build in
`/srv/pkgs/stable` and `/srv/pkgs/new` on the test client, copied to
the node first:

    #!/bin/sh
    # upgrade-packages <node> <stable|new>
    set -e
    node="$1"
    pkgs="/srv/pkgs/$2"
    tmp=$(ssh -o BatchMode=yes "root@$node" mktemp -d)
    trap 'ssh -o BatchMode=yes "root@$node" rm -rf "$tmp"' EXIT
    scp -o BatchMode=yes "$pkgs"/* "root@$node:$tmp/"
    # RHEL, Fedora:
    ssh -o BatchMode=yes "root@$node" \
        "dnf -y install --allowerasing $tmp/*.rpm ||
         dnf -y downgrade $tmp/*.rpm"
    # SLES, openSUSE:
    #ssh -o BatchMode=yes "root@$node" \
    #    zypper --non-interactive --no-gpg-checks install \
    #        --oldpackage --force "$tmp/*.rpm"
    # Ubuntu, Debian:
    #ssh -o BatchMode=yes "root@$node" \
    #    "DEBIAN_FRONTEND=noninteractive apt-get -y \
    #        --allow-downgrades install $tmp/*.deb"

With the builds in package repositories instead, install the exact
versions, e.g. `dnf -y install --allowerasing samba-4.24.10-1.el9
ctdb-4.24.10-1.el9 ...` or `apt-get -y --allow-downgrades install
samba=2:4.24.10-1 ctdb=2:4.24.10-1 ...`, with the list of packages
your nodes have installed.

Make sure the package scripts don't start or enable the services
behind the tests' back (e.g. `policy-rc.d` on Debian/Ubuntu, or
`systemctl disable` once after the first install): the tests expect
the services stopped while a build is installed.

The paths in the reset hook are the same on these distributions:
persistent ctdb databases in `/var/lib/ctdb/persistent`, tunables in
`/etc/ctdb/ctdb.tunables` or `/etc/ctdb/tunables.d/` (ctdb 4.23 or
newer), smb.conf in `/etc/samba/smb.conf`. If your nodes keep their
configuration in the registry (`config backend = registry` or
`include = registry`), set the options there in the reset hook
instead, with `net conf setparm` on one node while ctdb runs.

**Resetting the cluster** runs before every test module, after the tests
stopped all services and installed the stable build on every node. It
has to

- wipe every persistent ctdb database on every node (each node has a
  copy, a kept one would bring old state back on recovery),
- allow nodes with different versions: `AllowMixedVersions = 1` in
  `ctdb.tunables`, or with ctdb 4.23 or newer in a file in
  `tunables.d`,
- leave every node with the smb.conf the tests need (see below).

It may do anything else your site needs, e.g. your own shares. For
example:

    #!/bin/sh
    # reset <node> <node> <node>
    set -e
    for node in "$@"; do
        scp -o BatchMode=yes /srv/cfl/smb.conf "root@$node:/etc/samba/"
        ssh -o BatchMode=yes "root@$node" "
            rm -f /var/lib/ctdb/persistent/*.tdb.*
            mkdir -p /etc/ctdb/tunables.d
            echo 'AllowMixedVersions = 1' \
                >/etc/ctdb/tunables.d/cluster-test.tunables"
    done
    ssh -o BatchMode=yes "root@$1" \
        "mkdir -p /clusterfs/cfl && chmod 0777 /clusterfs/cfl"

## The smb.conf of the nodes

Checked with `testparm -s` after every reset:

    [global]
        clustering = yes
        security = ads
        workgroup = EXAMPLE
        realm = AD.EXAMPLE.COM
        netbios name = SMBCLUSTER
        allow unsafe cluster upgrade = yes
        machine password timeout = 0
        # and whatever else your site needs, e.g. idmap configuration

    [cfl]
        path = /clusterfs/cfl
        read only = no

    [cfl_ca]
        path = /clusterfs/cfl
        read only = no
        continuous availability = yes

- `allow unsafe cluster upgrade = yes`: the nodes run different
  versions during the rolling upgrade.
- `machine password timeout = 0`: every reset restores the machine
  account with an offline join, a password changed by the nodes would
  make that outdated.
- The share `[cfl]` on the cluster filesystem, writable for the SMB
  user of the tests.
- The same as `[cfl_ca]`, with `continuous availability = yes`.

The tests join the domain themselves: the machine account is
provisioned once with `net offlinejoin provision` (the provisioning
data is kept on the test client) and restored after each reset with
`net offlinejoin requestodj`, unless `net ads testjoin` succeeds.

## Running the tests

On the test client, with the tests and clients of the new build
installed from packages:

    SAMBA_CLUSTER_DESTRUCTIVE=yes \
    SAMBA_CLUSTER_NODES=node1,node2,node3 \
    SAMBA_CLUSTER_UPGRADE_PACKAGES=/srv/cfl/upgrade-packages \
    SAMBA_CLUSTER_START_SERVICES=/srv/cfl/start-services \
    SAMBA_CLUSTER_STOP_SERVICES=/srv/cfl/stop-services \
    SAMBA_CLUSTER_RESET_HOOK=/srv/cfl/reset \
    SAMBA_CLUSTER_DOMAIN=EXAMPLE \
    SAMBA_CLUSTER_REALM=ad.example.com \
    SAMBA_CLUSTER_NETBIOS_NAME=smbcluster \
    SAMBA_CLUSTER_SMB_USERNAME=administrator \
    SAMBA_CLUSTER_SMB_PASSWORD=... \
    SAMBA_CLUSTER_JOIN_USERNAME=Administrator \
    SAMBA_CLUSTER_JOIN_PASSWORD=... \
        samba-cluster-tests -v

`-v` prints every test as it runs. To run only one of the testsuites,
name it: `samba-cluster-tests -v samba.tests.cfl.rolling_upgrade` runs
only the rolling upgrade; it needs the same variables and wipes the
cluster as well. `--help` lists the testsuites, by the names selftest
gives them. Selftest runs the rolling upgrade once for each start level
and adds it to the name, e.g. `.start_level_1.0`; here
`SAMBA_CLUSTER_START_LEVEL` picks it.

`samba-cluster-tests` is installed with the path to the Python
modules of its build, so it also works when a package installs them
outside of Python's default path. From a build tree of the new build
(`./configure && make -j`), run `bin/samba-cluster-tests -v` from the
top directory. `python3 -m samba.tests.cluster_run` does the same, if
the modules are in Python's path.

`SAMBA_CLUSTER_NODES` lists the nodes in pnn order, by the names or
addresses ssh uses (and SMB, unless `SAMBA_CLUSTER_SMB_ADDRESSES` is
set). Optional settings:

| Variable | Default | Meaning |
|---|---|---|
| `SAMBA_CLUSTER_SSH` | `ssh -o BatchMode=yes` | how to reach a node |
| `SAMBA_CLUSTER_SSH_USER` | `root` | |
| `SAMBA_CLUSTER_SMB_ADDRESSES` | `SAMBA_CLUSTER_NODES` | names or addresses the SMB clients connect to, one for each node in the same order, static addresses that stay with their node, not public addresses |
| `SAMBA_CLUSTER_STATEDIR` | `/var/lib/samba` | STATEDIR of `smbd -b`, the tests keep a marker there on the first node |
| `SAMBA_CLUSTER_ODJ_FILE` | `~/.cache/samba-cluster-tests/odj-<netbios name>.txt` | the offline join provisioning data |
| `SAMBA_CLUSTER_SMBTORTURE` | smbtorture of the build tree or `$PATH` | |
| `SAMBA_CLUSTER_NEW_VERSION` | what smbd of the new build reports | |
| `SAMBA_CLUSTER_START_LEVEL` | the lowest level both builds support | cluster level the rolling upgrade starts at |

After changing what the upgrade helper installs, remove the marker the
tests keep in `SAMBA_CLUSTER_STATEDIR` on the first node, so that the
cluster is provisioned again.

## Planned: durable handles, public addresses and witness

Not implemented yet, this is where the tests are going:

- **Durable and persistent handles** in the load over all nodes: a
  client whose node goes away reconnects to another node with the same
  client GUID, reconnects its durable/persistent handles and replays
  pending creates, and every outcome is recorded with a timestamp. This
  needs the file ids of an open in the Python bindings.
- **Public addresses:** the clients connect to the public addresses of
  the cluster (or its name), so a node going away or an address being
  moved is a real client failover. The static addresses of
  `SAMBA_CLUSTER_SMB_ADDRESSES` keep working: a client connected to an
  address that doesn't move just reconnects to another address after
  its node went away. The public addresses would be taken from ctdb
  (`ctdb ip`) or given explicitly.
- **Witness:** CA clients register with the witness service, wait for
  the move notifications when an address moves or a node is drained,
  and reconnect to the node announced there.

In selftest the same tests would run against the simulated cluster,
with socket_wrapper providing the public addresses and their moves.
