# Corgit development and benchmarks

For repository operations and recovery, see the [Corgit guide](corgit.md).

## Build and test on the host

```sh
cargo build --frozen --release -p corgos_git --bin corgit
cargo test --frozen --release -p corgos_git
```

The interoperability tests use Git in disposable local repositories. The shared library uses Rust `alloc` and a filesystem adapter. The host binary uses the standard library and the CorgOS binary uses `libposix`. Use the host binary for format work and test the CorgOS binary in both QEMU guests with `tools/test_console.py`. The following loopback tests use disposable native Git peers. The SSH fixture requires OpenSSH client and server programs and an ordinary host account. Omit `--ssh` for HTTPS testing alone on the host. Both guest scripts accept `-a aarch64` as well.

```sh
python3 tools/test_corgit_host.py --ssh --large
python3 tools/test_corgit.py -a x86_64
python3 tools/test_corgit.py -a x86_64 --workers
python3 tools/test_corgit.py -a x86_64 --checkout
python3 tools/test_corgit.py -a aarch64 --accel --partial
python3 tools/test_corgit_ssh.py -a x86_64 --large
```

The SSH guest test sets the OpenSSH `RekeyLimit` to 256 KiB for the default clone and 2 MiB for the larger transfers. It compares the cloned blob with Git. The `--large` host test pushes 72 MiB of new blobs, fetches the update and clones the result over each selected transport. Run `python3 tools/test_corgit.py -a aarch64 --accel --large` for HTTPS or `python3 tools/test_corgit_ssh.py -a aarch64 --accel --large` for SSH in an ARM64 guest. Both exercise uploads, downloads and reopening a packed object as `corgi`. The HTTPS fixture also checks a compressible 64 MiB file at the decoded object limit. These disposable guests use a 128 MiB per-file limit. The installed default stays at 64 MiB.

The `--workers` test builds a pack with thousands of independent deltas. It compares both the parallel and low-memory serial indexes byte for byte with Git. It also checks that a file limit, a malformed record and a missing protocol flush leave no worker, staging lock or published HEAD.

The `--checkout` test clones 8,193 paths as `corgi` over loopback HTTPS. It checks the Git tree, a file larger than 4 MiB and the checkout byte count including repeated blobs, then repeats with a 128 MiB memory limit to verify the serial path. A third clone hits a 1 MiB file size limit in the writer. It must report the limit and leave no worker, partial file, staging lock, index or published ref.

The `--partial` test starts with one commit, deepens the clone and then retrieves the remaining history. It checks the requested blob IDs, offline reuse and branch switches. A simulated HTTP 503 leaves the original checkout intact. The test also checks that automatic requests never reuse an authorization header.

### Cloning CorgOS

To exercise a large checkout in a disposable guest, run the following on an ARM64 host with hardware virtualization. On x86-64 use `-a x86_64`. Omit `--accel` for software emulation. The test reserves 3 GiB of guest RAM, gives `corgi` a 1 GiB memory limit in that guest, builds a 1.5 GiB sparse ext2 disk and allows 20 minutes for cloning.

```sh
python3 tools/test_corgit.py -a aarch64 --accel --self-clone
```

A temporary HTTPS server on loopback offers the current committed HEAD and its history as a single branch. The guest logs in as `corgi`, checks the advertisement, clones the repository and compares HEAD and three working files against native Git. It checks the configured URLs and remote-tracking branches, creates a branch, stages a new file, edits it again, commits and checks the parent, reflog, selected blob and remaining working edit. The test excludes uncommitted host files, unrelated refs and submodule contents.

Two consecutive runs on macOS used the same source at `560abcb` with 7,166 index entries, four ARM64 virtual CPUs and hardware acceleration. The second build included the shared-page, positional read and tracked-file scan changes. Times include the guest command and the return to the shell prompt.

| Guest command | Before | After |
| --- | ---: | ---: |
| HTTPS clone and checkout | 18.03 s | 19.23 s |
| `switch -c self-test` | 0.29 s | 0.27 s |
| `status --porcelain -uno` | 44.95 s | 15.32 s |

Across three runs per build, tracked status took 43.04–45.98 seconds before and 14.55–16.86 seconds after. Clone times overlapped and varied with host load. These runs establish a speedup for tracked status only.

In an earlier ARM64 QEMU run with hardware acceleration, `corgi` cloned `54e9631` over loopback HTTPS in 414 seconds. The checkout and 15,370 loose objects used about 286 MiB and 24,529 inodes on ext2. After a guest sync and QEMU shutdown, a host check of the disk image matched 7,057 file hashes and modes, one submodule reference and all 7,058 index entries. Native Git reported a clean checkout and passed `git fsck --strict`.

A host build of Corgit at `3826dde` cloned a single-branch native Git pack of CorgOS at `52749b1` in 146 seconds. The checkout contained 7,057 files and one submodule reference. Native Git verified the blob IDs, modes and index, reported clean diffs and passed `git fsck --strict`. That run left the submodule directory empty. Allow space for both the 163 MiB worktree and the loose objects.

A separate host clone over HTTPS saw 32 advertised refs and checked out the public CorgOS repository in 145 seconds at `6ab1f87`. Native Git checked HEAD, status and object integrity. On both the XPS 9370 and the ThinkPad X1, the ordinary `corgi` account obtained the same HEAD over HTTPS using the system trust store.

### Filtered Linux checkout

On an XPS 9370 running Fedora, a loopback HTTPS peer replayed the same Git v2 responses for Linux `a10a019dd4`. Each release build ran `clone --depth=1 --filter=blob:none` twice into fresh directories on tmpfs. The baseline ran first and last. Each clone received 282.9 MiB of pack data. The timings exclude server pack generation, internet latency, SSD writes and verification after exit.

| Corgit | Elapsed per run | Mean CPU time | Mean peak RSS | Highest RSS |
| --- | ---: | ---: | ---: | ---: |
| `eee0d6b` | 10.22 s, 9.81 s | 14.83 s | 275.5 MiB | 277.6 MiB |
| Streaming checkout (change in `9dc39bf`) | 8.53 s, 8.24 s | 16.41 s | 275.7 MiB | 289.0 MiB |

Overlapping checkout with the next fetch cut mean elapsed time by 16.3% and used 10.6% more CPU time. All four runs passed checks of the refs, index, modes and contents of 96,039 paths including 102 symbolic links, plus `git fsck --strict`. On macOS, three runs per build took 54.8–93.7 seconds before and 47.0–88.7 seconds after. Host load varied too much to establish a speedup there.

The accelerated ARM64 CorgOS guest passed the `--checkout` test as `corgi` with a 768 MiB user memory limit for parallel checkout and 128 MiB for serial checkout. Both runs reported 4.1 MiB checked out across 8,193 paths. The 1 MiB file limit test confirmed cleanup and left the index and refs unpublished.

### Two parallel Linux checkouts

Point the test at a local Git repository containing Linux's first upstream commit, `1da177e4` (v2.6.12-rc2). This revision has 17,291 files and no parent commits. For current Linux, use the [full-history tests](#two-full-linux-histories).

```sh
python3 tools/test_corgit.py -a aarch64 --accel --linux-pair ../linux
```

The loopback peer serves that one commit. Two `corgi` processes run in the same guest with 3 GiB of RAM and a disposable 3 GiB ext2 disk. The test checks that the jobs overlap, samples memory and disk use and verifies both tips, indexes and three file hashes per checkout. It samples completion about once a second and reports the change in `/proc/iostat` counters between two syncs. Device writes include repeated changes to the same blocks.

Each packed clone stores 18,195 objects in one pack with a v2 index. Elapsed time covers both jobs, including checkout. Space and inode counts include both repositories. The accelerated ARM64 runs used loopback HTTPS under varying host load. Use the hardware runs to compare the client and filesystem changes.

| System | Storage | Both complete | Disk space | Inodes |
| --- | --- | ---: | ---: | ---: |
| ARM64 QEMU | Loose objects | 1,334 s | 672 MiB | 73,675 |
| ARM64 QEMU | Packed objects | 244 s | 573 MiB | 36,760 |
| ARM64 QEMU | Packed objects with grouped flushes and faster path lookup | 151.6 s | 573 MiB | 36,760 |

The XPS 9370 used the same read-only Git server over SSH and Wi-Fi for all three runs. Both clients ran as `corgi` on the 32 GiB NVMe root. Each command included a final HEAD check. These are single runs. The device counters include system activity during sampling.

| XPS 9370 | Both complete | NVMe writes | NVMe flushes |
| --- | ---: | ---: | ---: |
| Corgit `deae7d5` on `75554be` | 70.7 s | 294,010 | 24,388 |
| Corgit `e6b12c3` on `75554be` | 33.2 s | 294,094 | 287 |
| Corgit and storage stack at `3d61c5e` | 22.0 s | 294,220 | 288 |

The client changes reduced flushes. All three runs still wrote about 1.82 GiB for 573 MiB of disk growth. The POSIX server now reuses metadata within one permission check. The filesystem compares names in place, skips a second lookup on exclusive creation and copies dirty pages directly into the shared block buffer.

In 36-second `perf stacks` samples at 497 Hz, `vfsd` accounted for 25% of busy samples with the updated client alone and 7.5% with both changes. The hottest remaining stack was copying data during pack decompression. After sync and reboot, Fedora checked the unmounted filesystem, verified both packs with native Git and matched every file hash, executable bit and index entry to the commit.

### Two full Linux histories

The host benchmark runs two packed clones at once, switches both to the selected tag, then switches back to the original branch. Native Git verifies connectivity, refs and index contents. The test checks file contents, modes and link targets against the index. Use a tag that resolves to a different commit from HEAD.

```sh
cargo build --release --frozen -p corgos_git
python3 tools/test_corgit_history.py --source ../linux --tag v7.3-rc3
python3 tools/test_corgit_history.py --source ../linux --tag v7.3-rc3 --https
python3 tools/test_corgit_guest_history.py --source ../linux --tag v7.3-rc3 --arch aarch64 --accel
```

The host `--https` test requires a trusted, idle mirror with a single pack. A loopback HTTPS peer advertises the mirror's refs and sends the same complete pack to both clients, including any unreachable objects. Each client builds its own index from scratch. The harness compares both generated indexes and packs byte for byte with the mirror. This measures client work and local TLS, excluding Internet latency and server packing time.

The guest test uses `clone --packed` on a disposable 32 GiB ext2 disk inside CorgOS. Use the architecture matching the host for acceleration. All three tests need the full local Git database.

### XPS 9370 results

The XPS 13 9370 ran the Corgit build from `0c036a3` on CorgOS `3d61c5e` with 16 GiB of RAM and a 32 GiB ext2 partition on NVMe. The source was a fully packed local mirror of Linux at `a10a019dd4c7` with 1,483,437 commits reachable from master, 946 tags and 11,840,263 packed objects. The 6,433,437,864-byte pack and its index were already on disk. The physical run used root in a private test directory and left the ordinary user limits unchanged.

| Concurrent operation | First copy | Second copy |
| --- | ---: | ---: |
| Clone and check out master | 473.5 s | 474.7 s |
| Check out v7.3-rc3 detached | 6.6 s | 6.6 s |
| Switch back to master | 13.7 s | 6.8 s |

Times cover each command through exit. After each pair the test called `sync` and compared HEAD, all local branches and tags, the full v2 index and selected files against Git. The two destinations used 16.35 GiB and 204,668 inodes. Device counters over all three phases, including verification, showed 10.5 GiB read and 24.8 GiB written. The host test also checked both copies byte for byte and ran Git's connectivity check. The ARM64 guest completed the same revision changes as `corgi`.

During pack copying, Corgit accounted for 72.7% of busy samples in a 16-second `perf stacks` run at 497 Hz. The hottest Corgit offsets mapped to the SHA-1 compression loop. For a temporary executable, match the sampled offsets against that exact ELF file. The installed `/bin/corgit` can have different symbols. During file creation, `vfsd` accounted for 41.1% and `posixd` for 23.4% of busy samples in another 16-second run. The hottest kernel stacks updated shared page reference counts during IPC.

The same 9370 ran two local `clone --packed` commands on v0.2.5 with a newer Linux master at `a79543c10b20`. Each clone reused a 6,553,224,033-byte pack and its 423,967,392-byte index. The clones took 491.7 and 513.4 seconds and together used 17,128 MiB and 209,556 inodes. Both copies matched the source HEAD, index and four sampled files. This exercises local copying and checkout. It skips network reception and pack indexing.

Checking out `v7.3-rc3` took 342.7 and 304.5 seconds. Both trees reached `fd73f4a66598` with matching indexes and sample hashes. Switching back took 311.7 and 296.6 seconds and restored both copies to the source hashes. These switches were much slower than the earlier run, which started at a different revision. During the tag checkout, `vfsd` accounted for 54.1% of busy samples and Corgit for 34.6%. A comparison at identical revisions is needed to separate the cost of the larger change from changes in the software.

### Host performance

Use the same local repository and revision for both readers. The benchmark lists blobs in tree order and checks the length and SHA-256 digest of both complete streams. It then alternates the two clients with their output redirected to the null device.

```sh
cargo build --release --frozen -p corgos_git
python3 tools/bench_corgit_reads.py --source ../linux
```

Warm medians over three runs on Linux `a10a019dd4c7` covered 96,039 paths and 1,645,743,662 output bytes. The baseline used a host driver calling the original object reader at `ed0df31`. The serial and parallel measurements use the Corgit command itself. The Git column gives the median for the comparison with the parallel reader. Each client uses one process per pass. Corgit verifies each packed object's ID. Cached pages and the clients' verification work differ.

| Host | Original reader | Serial batch | Parallel batch | Git batch |
| --- | ---: | ---: | ---: | ---: |
| macOS arm64 | 13.80 s | 4.35 s | 2.20 s | 2.60 s |
| XPS 9370, Fedora x86-64 | 10.58 s | 6.26 s | 3.88 s | 2.94 s |

Parallel reads trade CPU time for shorter elapsed time. On macOS the four workers used about 4.75 CPU seconds per pass. Native Git used about 2.58. The slowest of three Mac runs took 3.91 seconds. On the XPS, Corgit used 7.1–7.5 CPU seconds per pass and Git used 2.9–3.0. These numbers cover verified bulk object reads. They do not predict time for a clone, checkout or incremental fetch.

Corgit uses RustCrypto's SHA-1 implementation and a reusable zlib-rs decoder for disk packs. Both fall back to portable code on CPUs without the corresponding instructions. On macOS, checkout workers call `fsync` on each file and request a drive flush after all workers finish. Index and ref locks keep their own flushes. The test with 512 files of 16 KiB each went from 2.67–2.77 seconds to 0.09–0.10 seconds. The host index caches stat data where timestamps are precise enough. The CorgOS adapter compares contents because its timestamps lack subsecond precision.

The paired local full-history test used the same mirror. Both `clone --packed` jobs copied the pack and index independently. The table gives elapsed seconds through the slower process exit, excluding verification. Native Git checked connectivity and both copies were verified against their indexes. These are local copies, with a warm source and varying host load.

| Host | Clone pair | Switch to v7.3-rc3 | Return to master |
| --- | ---: | ---: | ---: |
| macOS arm64 | 32.11 | 1.55 | 0.99 |
| XPS 9370, Fedora x86-64 | 59.28 | 1.35 | 1.17 |

Over loopback HTTPS each process also rebuilt the index for all 11,840,263 records in the 6,433,437,864-byte pack. Both generated indexes matched the original byte for byte on both hosts. Times below include the transfer, indexing and checkout through the slower process exit. Peak resident memory is the larger of the two client measurements. Independent verification runs between phases.

| Host | HTTPS clone pair | Peak per client | Switch to v7.3-rc3 | Return to master |
| --- | ---: | ---: | ---: | ---: |
| macOS arm64, serial indexing | 329.10 s | 829 MiB | 2.19 s | 1.20 s |
| macOS arm64, parallel indexing and checkout | 146.79 s | 910 MiB | 1.06 s | 1.06 s |
| XPS 9370, Fedora x86-64 | 519.88 s | 713 MiB | 1.31 s | 1.03 s |

## Storage implementation

During a network clone, Corgit reads objects from the pack it just verified. This avoids checking the loose object directories for every file. Opening the repository again uses the normal lookup and verification rules.

On CorgOS, Corgit uses `pread` to fetch a pack or index range in one request without changing the file offset. It falls back to seek and read if the POSIX server returns `ENOSYS`. The server uses one page for stat replies and omits the data window for path-only operations. The kernel updates contiguous shared page counts in one tree walk.

`status` and `diff` reuse parent directory checks while scanning adjacent tracked paths. The CorgOS client gets a regular file's type, mode and size from one `lstat` and verifies the contents, including the end of file. It cannot rely on second-resolution timestamps to detect a second edit of the same size.

On CorgOS a fresh checkout holds `.git/config` open. Staging a switch uses `.git/index.lock` instead. After each group of 128 files or 4 MiB, Corgit calls `fsync` on the open descriptor before starting the next file. CorgOS flushes the entire mount. The final flush and close must succeed before Corgit publishes the index or refs.

The [reference publication model](../formal/src/models/ref_publication.rs) checks competing writers and a reader. It also models the branch, both reflogs and prepared index for an attached commit. A failure before the ref moves rolls the logs back. If the ref moves and the index rename fails, the model checks that the prepared index remains available. These checks assume cleanup succeeds after a recoverable error. They exclude power loss.

## Next steps toward self-hosting

Measure index construction on CorgOS with a full Linux pack. Track peak memory, writes and flushes alongside elapsed time. Conflict resolution for symlinks and file/directory changes is still open.
