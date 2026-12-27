# Corgit storage

The `corgos_git` library uses `no_std` and `alloc`. The host binary supplies the filesystem and stdout. Both call the same command parser. Git is needed for the interoperability tests only.

```sh
cargo test --release --frozen -p corgos_git
cargo run --release --frozen -p corgos_git -- --help
```

## Repository format

Corgit reads SHA-1 repositories with a regular Git directory, loose objects, pack versions 2 and 3 with v2 indexes, loose heads and tags, and `packed-refs`. A revision can be a full object ID, `HEAD`, a local branch or tag, or a full local ref name. Use the full name if a branch and tag share a name. Creating a branch requires a commit. Use `tag NAME [REV]` for a direct tag or `tag -a NAME --author 'Name <email>' -m MESSAGE [REV]` to write an annotated tag. Creating a branch from an annotated tag follows it to its commit.

`fetch SOURCE [REF]` copies a local branch or tag and updates only `FETCH_HEAD`. It defaults to the source HEAD. A concurrent update to `FETCH_HEAD` during a transfer is preserved. After `init` and `fetch`, use `checkout -b main FETCH_HEAD` to populate the initial branch, index and working files. The standalone `branch` command refuses to create the current branch in an empty working repository. Use `branch -d NAME` to delete a branch contained in HEAD or `branch -D NAME` to explicitly discard an unmerged branch. Neither deletes the active branch. `tag -d NAME` removes a tag. Deleting a loose ref also removes its older packed value and any peeled tag entry under the Git locks.

The pack reader expands offset and reference deltas iteratively and checks the requested object's ID. It checks both file hashes for packs loaded into memory. Large packs stay on disk. On reopen Corgit checks the headers, sizes and common pack ID, then checks the offset, zlib stream and object ID on demand. For repeated lookups it samples every 128th ID in the sorted v2 index. Git's large-offset table addresses objects beyond 4 GiB.

A normal transfer follows commit parents and trees, tag targets and tree entries. `clone --packed` copies whole pack and index pairs from a trusted local mirror in 256 KiB chunks. It checks both file hashes, branch tips, tags and HEAD. The source must stay quiescent and contain no loose objects, shallow boundaries, promisor packs or alternate object stores. Whole packs can include unreachable objects. Check connectivity with Git before copying. Corgit does not traverse every historical edge during this operation.

An HTTPS or SSH clone keeps a single verified pack, writes a v2 index with a CRC for each record and reuses the pack in memory for checkout. Fetching into an existing repository writes missing objects as loose files.

A local clone needs a new destination directory. By default it writes reachable objects as loose files. Both modes preserve local heads, tags and a symbolic or detached HEAD. A working clone writes a v2 index and checks out the committed files, including executable bits. Gitlinks become empty submodule directories. Relative links may go up within the tree and must lead directly to a tracked file or directory. Absolute links, link chains and dangling targets stop checkout. Hooks, source configuration, remote refs, staged changes and untracked files stay in the source.

Use `checkout BRANCH` to switch branches, `checkout -b NAME [REV]` to create and switch, or `checkout --detach REV` to inspect a revision. `switch` accepts `-c` for branch creation. `pull SOURCE [REF]` fetches and requests a fast-forward. `merge --ff-only REV` advances the current branch without creating a merge commit. `ORIG_HEAD` records the old tip when advancing.

For divergent branches, use `merge --author 'Name <email>' -m MESSAGE REV`. The result records the current tip first and REV second. Add `--no-ff` immediately after `merge` to request a merge commit even when REV extends the current branch. `rebase --author 'Name <email>' REV` replays an ordinary, linear sequence onto REV. It keeps each original author, timestamp and message, uses the supplied identity as committer and drops patches already applied upstream. It refuses merge commits, signatures and other additional headers in the replay range.

The history walker requires a single merge base. It bounds the combined search to 100,000 commits, 500,000 parent edges and 128 MiB of commit data. Rebase accepts up to 512 commits and two million file entries across its merge inputs. For a file changed on both sides, identical changes and changes to separate paths are resolved first. The line merger requires UTF-8 text up to 256 KiB and 4,096 lines with at least one shared context line separating different edits. Each line comparison has a bounded longest-common-subsequence table. Ambiguous overlaps, binary changes on both sides and add/add or delete/edit conflicts stop the operation before ref or worktree publication. A failed replay does not check out intermediate commits.

A commit requires an attached branch, a working repository with a direct `core.bare = false` setting, an explicit identity and a list of regular files relative to the repository root. For example, `corgit commit --author 'Corgi User <corgi@example.invalid>' -m 'Add the build script' build.sh` assigns the same identity and UTC timestamp to author and committer. Corgit stores the selected files as raw bytes and takes their executable bits from the filesystem. Specify literal paths. It does not apply ignore rules, run filters or hooks, walk directories, infer deletions or stage other edits.

The index must be a plain stage-zero v2 index whose entries produce the exact tree at HEAD. A first commit can start without an index. Corgit accepts the optional TREE cache and discards it on rewrite. It refuses other extensions, staged changes, conflicts and operations such as merges or rebases. The new tree retains all unselected entries including symlinks and Gitlinks.

A push takes one named branch or tag and an explicit local bare directory with `[core]` and `bare = true`. By default, a branch may only advance and an existing tag may only retain its current value. An ambiguous short name needs a full ref such as `refs/tags/v1`. Use `--force-with-lease=OID` to replace only the specified old tip or `--force-with-lease=` to require a new ref. Explicit `--force` allows a rewrite without a caller-supplied old tip. All three modes compare the observed value again under lock before publication. Corgit does not run server hooks, enforce a server's branch policy, write reflogs or configure remotes. Use only repositories you control. Do not use this local transport on a managed Git service's storage.

## Filesystem contract

Choose a trusted root. Corgit rejects symlinks in repository metadata and creates checkout paths exclusively. Keep the directory hierarchy stable during an operation. Concurrent ref writers must follow Git's lockfile protocol. Keep pack maintenance and garbage collection separate from transfers.

`Fs::checkout_files` can group worktree writes on one filesystem during a fresh clone or when staging replacements. File creation is exclusive. The adapter must report errors and finish every flush before returning success. A failed barrier stops publication of the index and refs. The host can overlap up to eight flushes. CorgOS uses a mount-wide barrier. Metadata locks keep their individual flushes.

The `Fs` adapter must create files exclusively, flush complete writes and support atomic rename within one directory, including replacement of an existing regular file. A reference update creates `<ref>.lock`, rechecks the loose or packed old value while holding that lock, then renames the lock to the destination. On failure it removes its own lock. A filesystem that lacks atomic rename must report an error. Emulating rename with unlink and copy would expose missing or partial references.

Switching or advancing a branch refuses staged changes and checks affected files for local edits and untracked collisions. Unrelated edits stay in place. Corgit checks a tracked symlink by reading its target without following it. It refuses changes to submodules and replacements of directories by regular files. Checkout, merge and rebase write and flush every replacement to an exclusive sibling named `.corgit-new-NAME` before moving any originals. Allow space for all changed files. Each original moves to `.corgit-old-NAME`. Corgit reserves the vacant destination with an empty file and renames the prepared file into place. For names longer than 42 bytes, `NAME` is `id-` followed by the SHA-1 of the filename bytes.

Before publishing HEAD or the branch tip, a failure triggers an attempt to restore the originals. After an interruption, files may be missing, empty or already replaced. Stop other writers and inspect the lock files, both revisions and the sibling files before recovery. A new sibling can be incomplete and an old sibling can be an empty reservation. Keep any backups until you have verified the contents. Changes to several files cannot be atomic as a group.

A commit writes the proposed index to `.git/index.lock` and acquires `.git/HEAD.lock`. It rechecks the current index, HEAD and branch tip before publishing the new branch value. The final rename publishes the index. If that rename fails, `IndexPending` reports the commit ID and keeps the prepared index. Check for active writers, confirm HEAD still matches the reported ID and inspect the lock before recovery. With Git installed, `GIT_INDEX_FILE=.git/index.lock git diff --cached --exit-code HEAD` should find no differences. Only then, while the repository stays idle, replace `.git/index` with `.git/index.lock`.

This gives atomic visibility for one file. It does not promise durability across power loss. A failed clone can leave an incomplete directory. HEAD is published last. A failed commit or push can leave unreachable objects. Inspect an interrupted operation before removing any stale lock.

## Bounds and exclusions

- Up to 32 MiB per decoded object and 64 deltas per chain. Local pack storage allows 64 packs, 32 GiB of pack data and 33,554,432 objects in total. Small packs can use a shared in-memory budget of 64 MiB and 100,000 objects. Indexes, decoded objects and buffers require additional memory.
- Up to 1,024 selected files and 128 MiB per commit, 24 MiB of index data, 512 bytes of identity and 64 KiB of message text.
- Graph transfers allow 100,000 unique objects and 512 MiB of object contents. Network imports allow a separate 512 MiB for rereading delta bases and buffer one pack up to 64 MiB.
- Each checkout can write 3 GiB of file data and visit 160,000 entries including directories, with 8 MiB of names and a 2,048-byte path limit.
- UTF-8 paths and refs. Tree names containing control characters or backslashes are unsupported. Ref names are limited to 1,024 bytes. The packed refs file is limited to 2 MiB. The host adapter reads at most 16,384 names per directory.
- No alternate object stores, shallow history, linked worktrees, repository extensions, SHA-256 repositories, object ID abbreviations or revision expressions. See [network transports](../../docs/corgit.md#https-and-ssh-remotes) for wire protocol and transfer limits.
