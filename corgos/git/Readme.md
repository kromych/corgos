# Corgit storage

The `corgos_git` library uses `no_std` and `alloc`. The host binary supplies the filesystem and stdout. Both call the same command parser. Git is needed for the interoperability tests only.

```sh
cargo test --release --frozen -p corgos_git
cargo run --release --frozen -p corgos_git -- --help
```

## Repository format

Corgit reads SHA-1 repositories with a regular Git directory, loose objects, pack versions 2 and 3 with v2 indexes, loose heads and tags, and `packed-refs`. A revision can be a full object ID, `HEAD`, a local branch or tag, or a full local ref name. Use the full name if a branch and tag share a name. Creating a branch requires a commit. Creating a tag writes a direct reference. Existing annotated tags keep their tag objects.

The pack reader checks the pack and index hashes, object offsets, object sizes, zlib stream boundaries and the requested object's ID. It expands offset and reference deltas iteratively. A transfer follows commit parents and trees, tag targets and tree entries. The supported checks do not replace `git fsck --strict`.

A local clone needs a new destination directory. It writes the reachable objects as loose files and preserves local heads, tags and a symbolic or detached HEAD. A working clone writes an index v2 and checks out the committed files, including executable bits. Gitlinks become empty submodule directories. A bare clone can store symlink objects. Working checkouts refuse symlinks. Hooks, the source config, remote refs, staged changes and untracked files stay in the source.

A push takes one branch and an explicit local bare directory with `[core]` and `bare = true`. It creates the same branch there or checks that its old tip is an ancestor of the new commit. Corgit does not run server hooks, enforce a server's branch policy, write reflogs or configure remotes. Use only repositories you control. Do not use this local transport on a managed Git service's storage.

## Filesystem contract

Choose a trusted root. Corgit rejects symlinks in repository metadata and creates checkout paths exclusively. Keep the directory hierarchy stable during an operation. Concurrent ref writers must follow Git's lockfile protocol. Keep pack maintenance and garbage collection separate from transfers.

The `Fs` adapter must create files exclusively, flush complete writes and support atomic rename within one directory, including replacement of an existing regular file. A reference update creates `<ref>.lock`, rechecks the loose or packed old value while holding that lock, then renames the lock to the destination. On failure it removes its own lock. A filesystem that lacks atomic rename must report an error. Emulating rename with unlink and copy would expose missing or partial references.

This gives atomic visibility for one file. It does not promise durability across power loss. A failed clone can leave an incomplete directory. HEAD is published last. A failed push can leave unreachable objects in the destination. Inspect an interrupted operation before removing any stale lock.

## Bounds and exclusions

- 16 MiB per decoded object, 64 MiB of compressed packs in total, 64 packs and 100,000 index entries. Packs load on the first loose-object miss. Memory for indexes, checksums and expanded data is additional.
- Up to 64 deltas per chain, 100,000 unique objects and 512 MiB of object contents per transfer. Checkout has its own 512 MiB limit, 100,000 entries, 8 MiB of names and a 2,048-byte path limit.
- UTF-8 paths and refs. Tree names containing control characters or backslashes are unsupported. Ref names are limited to 1,024 bytes. The packed refs file is limited to 2 MiB. The host adapter reads at most 16,384 names per directory.
- No alternate object stores, shallow history, linked worktrees, repository extensions, SHA-256 repositories, object ID abbreviations, revision expressions or network transport.
