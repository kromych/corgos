# Corgit

Corgit uses the same Git object and reference code on CorgOS and the build host. It works in a repository root or a directory selected with `-C`. It does not run Git or shell commands on behalf of a repository.

## Try it on CorgOS

Run these commands in your home directory as an ordinary user. Choose a new directory for the example.

```sh
corgit init work
echo hello > work/note
corgit -C work hash-object -w note
corgit -C work tag example ce013625030ba8dba906f756967f9e9ca394464a
corgit -C work cat-file -p example
corgit -C work show-ref
```

The ID above is Git's blob ID for `hello` followed by a newline. An unannotated tag can name this blob directly. A branch needs a commit. Writing a blob leaves the index and the current branch unchanged.

## Branches and tags

Continue in the `work` repository above. Use your own name and email. Each commit takes literal paths relative to the repository root. Pass only files you want to add or update. Corgit leaves other edits in place and does not apply ignore rules or filters.

```sh
corgit -C work commit --author 'Dev <dev@example.org>' -m 'Add note' note
corgit -C work checkout -b review
echo more > work/details
corgit -C work commit --author 'Dev <dev@example.org>' -m 'Add details' details
corgit -C work checkout main
corgit -C work merge --ff-only review
corgit -C work tag -a v1 --author 'Dev <dev@example.org>' -m 'First version'
```

Use `branch` or `tag` without a name to list them. `branch NAME [REV]` creates a branch without switching. `switch NAME` and `checkout NAME` switch branches. To inspect a tag or commit, use `checkout --detach REV`. Create a branch before making new commits. `branch -d NAME` checks that HEAD contains the branch. `branch -D NAME` can discard unmerged commits. Neither removes the current branch. `tag -d NAME` deletes the named tag.

## Local remotes

```sh
corgit init --bare sink.git
corgit -C work push ../sink.git main
corgit -C work push ../sink.git v1
corgit clone sink.git checkout
corgit -C checkout fetch ../sink.git main
corgit -C checkout rev-parse FETCH_HEAD
```

Clone reads loose objects and indexed packs, copies local branches and tags, checks out the current commit and creates a Git index. Use `clone --bare` to skip checkout. See the [storage limits](../corgos/git/Readme.md) for pack, delta and checkout bounds.

Local push writes to an explicit bare repository. It uses the same ref name. If a branch and tag share a name, use the full name, for example `refs/tags/v1`. By default a push can create a ref or advance a branch by fast-forward. To replace a known tip use `push --force-with-lease=OID DEST REF`, substituting the full expected destination ID. An empty lease requires an absent destination ref. `--force` can discard history without checking your expected ID. Corgit still refuses an update if the destination changes during transfer.

### Full history from a local mirror

Use `--packed` with a trusted local Git repository whose objects are all in packs. Stop writes and repacking while cloning. The destination gets independent copies of the packs, indexes, local branches and tags. This includes every object in the packs, even objects no branch or tag can reach. Only copy mirrors whose entire contents you may keep.

```sh
corgit clone --packed /mirror linux
corgit -C linux checkout --detach v7.3-rc3
corgit -C linux switch master
```

Check the source with `git fsck --connectivity-only` on the host. Use `git count-objects -v` to check for loose objects. A fully packed mirror has `count: 0`. The copy checks both file hashes and the refs before publishing HEAD. It trusts the source for historical connectivity. If the operation stops before HEAD appears, discard the incomplete destination and retry in a new directory.

For two current Linux checkouts, plan for at least 24 GiB of free space and 210,000 free inodes in addition to the source. The filesystem must support case-sensitive names and symbolic links. On CorgOS run `ulimit -a` before starting. The default 64 MiB file limit for ordinary users is too small for a multi-gigabyte pack. An administrator can set a per-user limit in `/etc/limits.conf`. The guest benchmark grants `corgi` 8 GiB per file and 1 GiB of memory on its disposable disk.

## Merge and rebase

`fetch SOURCE [REF]` writes `FETCH_HEAD` without changing your current branch or working files. `pull SOURCE [REF]` fetches and attempts a fast-forward of the current branch. When branches diverge, choose how to integrate them.

- `merge --author 'Dev <dev@example.org>' -m 'Integrate review' review` creates a two-parent commit if needed. Add `--no-ff` after `merge` to create it even when the branch can fast-forward.
- `rebase --author 'Dev <dev@example.org>' main` replays the current branch's linear commits onto `main`. It preserves each author's name, timestamp and message. Your identity becomes the committer. Rebase can change commit IDs. It refuses merge commits and signed or nonstandard headers in the replay range.

Checkout, merge and rebase require an unstaged v2 index matching HEAD. They refuse to overwrite local edits or untracked files in the affected paths. A merge can combine changes to different paths or separated lines in the same text file. On conflict Corgit reports the path and leaves HEAD, index and working files unchanged. Resolve the competing edits in a new commit or use Git for manual conflict resolution. No merge or rebase remains in progress. After a successful integration, `ORIG_HEAD` names the previous tip.

## HTTPS and SSH remotes

Use the same repository URL for `ls-remote`, `clone`, `fetch`, `pull` and `push`. Corgit never guesses a remote from repository configuration. For example, these commands clone a project and fetch its current main branch.

```sh
corgit ls-remote https://github.com/kromych/corgos.git
corgit clone https://github.com/kromych/corgos.git corgos
corgit -C corgos fetch https://github.com/kromych/corgos.git main
corgit -C corgos rev-parse FETCH_HEAD
```

Clone imports the advertised branches and tags. Fetch requests a single branch or tag and updates only `FETCH_HEAD`. With no name it requests the remote `HEAD`. Pull also fast-forwards the current branch after checking the worktree. A failed pull may leave a successful fetch available for inspection. Use `refs/heads/NAME` or `refs/tags/NAME` to disambiguate.

### HTTPS

Use `https://HOST[:PORT]/PATH` with a valid server certificate and a correct clock. CorgOS uses the system trust store. It permits same-origin HTTPS redirects during discovery. Use the canonical repository URL since the client never replays a POST. The host adapter uses curl with certificate verification and refuses redirects.

To authenticate, place one HTTP header of the form `Authorization: Bearer TOKEN` or `Authorization: Basic BASE64` in a private regular file outside the checkout. Basic uses the base64 encoding of the username, a colon and the access token. Use a private directory and file mode `0600` or `0400`. On CorgOS, the file must belong to the caller. Keep credentials out of URLs, commands, logs and remote-controlled directories. Use the file only with its intended server.

```sh
corgit --auth-file /home/corgi/.git-auth -C checkout push https://git.example.org/team/project.git review
```

### SSH

Use `ssh://[USER@]HOST[:PORT]/PATH` for an absolute path or `[USER@]HOST:PATH` for a path interpreted by the remote Git service. The default account is `git`. Corgit runs only `git-upload-pack` and `git-receive-pack` over a noninteractive channel. Repository paths may contain ASCII letters, digits, underscores, dots, plus signs, hyphens and slashes.

CorgOS reads an unencrypted OpenSSH P-256 key from `~/.ssh/id_ecdsa` and a separate host key file from `~/.ssh/corgit_known_hosts`. Here `~` means the account's home directory. Use mode `0700` on the directory and `0600` or `0400` on both files. Verify the server's public key independently before adding a line of the form `HOST ecdsa-sha2-nistp256 BASE64`. For a custom port use `[HOST]:PORT` in that line. Only exact, unambiguous pins are accepted. There is no password prompt or automatic enrollment.

The host uses OpenSSH with strict host key checking and batch authentication. Set `CORGIT_SSH_CONFIG` to a trusted OpenSSH configuration file to select different identity and known-host files. Neither implementation forwards the SSH agent to the server.

```sh
corgit clone git@git.example.org:team/project.git checkout
corgit -C checkout pull git@git.example.org:team/project.git main
corgit -C checkout push git@git.example.org:team/project.git refs/heads/review
corgit -C checkout push git@git.example.org:team/project.git refs/tags/test
```

### Update checks and limits

A push updates one named branch or tag. Normal pushes refuse a branch rewind or replacement of an existing tag. Use `--force-with-lease=EXPECTED_OID` with the full expected remote object ID for an intentional replacement, or `--force-with-lease=` to require a new ref. `--force` skips those checks. All updates include the tip observed during discovery and require a positive status for the exact ref. The server can still refuse an update. If the connection ends after sending a push, check `ls-remote` before retrying.

Corgit uses Git's v0 SHA-1 protocol. The client validates the full advertisement before listing refs and checks the pack checksum, delta limits and object graph before publishing fetched refs. Fetch requests complete history without sending local object IDs. A new HTTPS or SSH clone stores the received pack and a Git v2 pack index. Fetch and pull into an existing repository add only missing objects as loose files. Push compresses individual objects without deltas, omits advertised tips and can reuse unchanged objects from the old branch's tree. A large initial push can exceed the size of a native Git pack.

Advertisements are limited to 2 MiB and 16,384 refs. Each transfer buffers one pack of up to 64 MiB, plus object decoding and compression space. See the [object limits](../corgos/git/Readme.md) before importing large repositories. CorgOS checks for stalled sockets after 15 seconds without progress and checks a 45-second discovery budget and a five-minute exchange budget between operations. Host helper processes have a five-minute deadline. Failed transfers can leave unreferenced objects or an incomplete clone directory.

## Build and test on the host

```sh
cargo build --frozen --release -p corgos_git --bin corgit
cargo test --frozen --release -p corgos_git
```

The interoperability tests use Git in disposable local repositories. The shared library uses Rust `alloc` and a filesystem adapter. The host binary uses the standard library and the CorgOS binary uses `libposix`. Use the host binary for format work and test the CorgOS binary in both QEMU guests with `tools/test_console.py`. The following loopback tests use disposable native Git peers. The SSH fixture requires OpenSSH client and server programs and an ordinary host account. Omit `--ssh` for HTTPS testing alone on the host. Both guest scripts accept `-a aarch64` as well.

```sh
python3 tools/test_corgit_host.py --ssh
python3 tools/test_corgit.py -a x86_64
python3 tools/test_corgit_ssh.py -a x86_64 --bulk
```

### Cloning CorgOS

To exercise a large checkout in a disposable guest, run the following on an ARM64 host with hardware virtualization. On x86-64 use `-a x86_64`. Omit `--accel` for software emulation. The test reserves 3 GiB of guest RAM, builds a 1.5 GiB sparse ext2 disk and allows 20 minutes for cloning.

```sh
python3 tools/test_corgit.py -a aarch64 --accel --self-clone
```

A temporary HTTPS server on loopback offers the current committed HEAD and its history as a single branch. The guest logs in as `corgi`, checks the advertisement, clones the repository and compares HEAD and three working files against native Git. The test excludes uncommitted files, unrelated refs and submodule contents.

In a separate ARM64 QEMU run with hardware acceleration, `corgi` cloned `54e9631` over loopback HTTPS in 414 seconds. The checkout and 15,370 loose objects used about 286 MiB and 24,529 inodes on ext2. After a guest sync and QEMU shutdown, a host check of the disk image matched 7,057 file hashes and modes, one submodule reference and all 7,058 index entries. Native Git reported a clean checkout and passed `git fsck --strict`.

A host build of Corgit at `3826dde` cloned a single-branch native Git pack of CorgOS at `52749b1` in 146 seconds. The checkout contained 7,057 files and one submodule reference. Native Git verified the blob IDs, modes and index, reported clean diffs and passed `git fsck --strict`. The submodule needs a separate checkout. Allow space for both the 163 MiB worktree and the loose objects.

A separate host clone over HTTPS saw 32 advertised refs and checked out the public CorgOS repository in 145 seconds at `6ab1f87`. Native Git checked HEAD, status and object integrity. On both the XPS 9370 and the ThinkPad X1, the ordinary `corgi` account obtained the same HEAD over HTTPS using the system trust store.

### Two parallel Linux checkouts

Point the test at a local Git repository containing Linux's first upstream commit, `1da177e4` (v2.6.12-rc2). This revision has 17,291 files and no parent commits. Current Linux exceeds Corgit's object, pack and checkout limits.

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

Two attempts to clone current Linux from GitHub in parallel reached the 64 MiB pack limit. The reported 67,108,872-byte limit includes the eight-byte Git negotiation reply. Increasing disk capacity leaves these client limits in place.

### Two full Linux histories

The host benchmark runs two packed clones at once, switches both to the selected tag, then switches back to the original branch. Native Git verifies connectivity, refs and index contents. The test checks file contents, modes and link targets against the index. Use a tag that resolves to a different commit from HEAD.

```sh
cargo build --release --frozen -p corgos_git
python3 tools/test_corgit_history.py --source ../linux --tag v7.3-rc3
python3 tools/test_corgit_guest_history.py --source ../linux --tag v7.3-rc3 --arch aarch64 --accel
```

The guest test runs the pair on a disposable 32 GiB ext2 disk inside CorgOS. Use the architecture matching the host for acceleration. Both tests need the full local Git database. HTTPS and SSH still use the buffered network transfer described above.

### XPS 9370 results

The XPS 13 9370 ran the Corgit build from `0c036a3` on CorgOS `3d61c5e` with 16 GiB of RAM and a 32 GiB ext2 partition on NVMe. The source was a fully packed local mirror of Linux at `a10a019dd4c7` with 1,483,437 commits reachable from master, 946 tags and 11,840,263 packed objects. The 6,433,437,864-byte pack and its index were already on disk. The physical run used root in a private test directory and left the ordinary user limits unchanged.

| Concurrent operation | First copy | Second copy |
| --- | ---: | ---: |
| Clone and check out master | 473.5 s | 474.7 s |
| Check out v7.3-rc3 detached | 6.6 s | 6.6 s |
| Switch back to master | 13.7 s | 6.8 s |

Times cover each command through exit. After each pair the test called `sync` and compared HEAD, all local branches and tags, the full v2 index and selected files against Git. The two destinations used 16.35 GiB and 204,668 inodes. Device counters over all three phases, including verification, showed 10.5 GiB read and 24.8 GiB written. The host test also checked both copies byte for byte and ran Git's connectivity check. The ARM64 guest completed the same revision changes as `corgi`.

During pack copying, Corgit accounted for 72.7% of busy samples in a 16-second `perf stacks` run at 497 Hz. The hottest Corgit offsets mapped to the SHA-1 compression loop. For a temporary executable, match the sampled offsets against that exact ELF file. The installed `/bin/corgit` can have different symbols. During file creation, `vfsd` accounted for 41.1% and `posixd` for 23.4% of busy samples in another 16-second run. The hottest kernel stacks updated shared page reference counts during IPC.

## Storage and limits

During a network clone, Corgit reads objects from the pack it just verified. This avoids checking the loose object directories for every file. Opening the repository again uses the normal lookup and verification rules.

On CorgOS a fresh checkout holds `.git/config` open. Staging a switch uses `.git/index.lock` instead. After each group of 128 files or 4 MiB, Corgit calls `fsync` on the open descriptor before starting the next file. CorgOS flushes the entire mount. The final flush and close must succeed before Corgit publishes the index or refs.

Use a private repository with stable paths. On CorgOS use ext2 for persistent work and `/tmp` for small experiments that may disappear on reboot. Checkout uses full ext2 names up to 255 bytes. Directory listings can truncate names at 63 bytes, so metadata that must be enumerated, including any `.lock` suffix, is limited to 62 bytes per component. When discarding a checkout with longer filenames on CorgOS, remove those files by their full paths before using recursive removal. The Linux revision above has three such files.

A writer creates a sibling lock file exclusively, writes and flushes the contents and checks the destination while it holds the lock. Publishing the completed file uses a same-directory rename. A competing writer leaves an existing lock alone. If interrupted, check for an active writer before inspecting or removing a stale lock.

The [reference publication model](../formal/src/models/ref_publication.rs) explores two writers and a reader with missing, matching or stale expected tips. It checks that each matching writer has a path to success, stale writers cannot publish and an open reader can retain the old value. The model covers one reference and recoverable write failures.

Corgit checks the branch and index under locks before publication. If the branch advances but the final index rename fails, keep the reported commit ID and inspect `.git/index.lock` before continuing. Checkout uses sibling backups for changed files. After an interruption check for `.corgit-*` files. See the [filesystem contract](../corgos/git/Readme.md#filesystem-contract) for recovery details.

The CorgOS VFS serializes rename operations. Ext2 stages the directory, inode and allocation changes, coalesces repeated writes and restores the original blocks after a recoverable write error. The staging limit is 256 distinct filesystem blocks. FAT does not support this publication operation. A successful rename makes the new file visible to subsequent opens. Readers with an open descriptor keep the old contents. A power failure or a device that stops accepting writes can still require filesystem recovery.

## Next steps toward self-hosting

For large HTTPS and SSH transfers, stream incoming packs to disk, build their indexes with bounded memory and negotiate incremental fetches. Track the number of writes and flushes alongside elapsed time when repeating the two-clone test.
