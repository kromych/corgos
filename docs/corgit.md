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

## Merge and rebase

`fetch SOURCE [REF]` writes `FETCH_HEAD` without changing your current branch or working files. `pull SOURCE [REF]` fetches and attempts a fast-forward of the current branch. When branches diverge, choose how to integrate them.

- `merge --author 'Dev <dev@example.org>' -m 'Integrate review' review` creates a two-parent commit if needed. Add `--no-ff` after `merge` to create it even when the branch can fast-forward.
- `rebase --author 'Dev <dev@example.org>' main` replays the current branch's linear commits onto `main`. It preserves each author's name, timestamp and message. Your identity becomes the committer. Rebase can change commit IDs. It refuses merge commits and signed or nonstandard headers in the replay range.

Checkout, merge and rebase require an unstaged v2 index matching HEAD. They refuse to overwrite local edits or untracked files in the affected paths. A merge can combine changes to different paths or separated lines in the same text file. On conflict Corgit reports the path and leaves HEAD, index and working files unchanged. Resolve the competing edits in a new commit or use Git for manual conflict resolution. No merge or rebase remains in progress. After a successful integration, `ORIG_HEAD` names the previous tip.

## Read public refs over HTTPS

On CorgOS, run `corgit ls-remote https://github.com/kromych/corgos.git` to list the advertised Git object IDs and names. The client uses the system trust store, checks the clock and accepts same-origin HTTPS redirects. It accepts Git v0 SHA-1 advertisements up to 2 MiB and validates the complete response before printing any names. This command does not transfer objects. It accepts no credentials in the URL.

## Build and test on the host

```sh
cargo build --frozen --release -p corgos_git --bin corgit
cargo test --frozen --release -p corgos_git
```

The interoperability tests use Git in disposable local repositories. The shared library uses Rust `alloc` and a filesystem adapter. The host binary uses the standard library and the CorgOS binary uses `libposix`. Use the host binary for format work and test the CorgOS binary in both QEMU guests with `tools/test_console.py`. Run `python3 tools/test_corgit.py -a x86_64` or `python3 tools/test_corgit.py -a aarch64` to check HTTPS discovery and a complete local clone and push in QEMU.

## Storage and limits

Use a private repository with stable paths. On CorgOS, use ext2 for persistent work or `/tmp` for experiments that may disappear on reboot. The directory listing format can truncate names at 63 bytes. Corgit refuses ambiguous names and limits each component to 62 bytes, including the `.lock` suffix when it needs one. This limit applies to the CorgOS adapter.

A writer creates a sibling lock file exclusively, writes and flushes the contents and checks the destination while it holds the lock. Publishing the completed file uses a same-directory rename. A competing writer leaves an existing lock alone. If interrupted, check for an active writer before inspecting or removing a stale lock.

Corgit checks the branch and index under locks before publication. If the branch advances but the final index rename fails, keep the reported commit ID and inspect `.git/index.lock` before continuing. Checkout uses sibling backups for changed files. After an interruption check for `.corgit-*` files. See the [filesystem contract](../corgos/git/Readme.md#filesystem-contract) for recovery details.

The CorgOS VFS serializes rename operations. Ext2 stages the directory, inode and allocation changes, coalesces repeated writes and restores the original blocks after a recoverable write error. The staging limit is 256 distinct filesystem blocks. FAT does not support this publication operation. A successful rename makes the new file visible to subsequent opens. Readers with an open descriptor keep the old contents. A power failure or a device that stops accepting writes can still require filesystem recovery.

## Next steps toward self-hosting

1. Keep Git object, tree, reference, pack and index compatibility covered by tests in both directions against native Git. Use small local remotes to test checkout and fast-forward updates before moving data over a network.
2. Add transport-independent packet lines, capability negotiation and bounded pack streaming. Exercise fetch and push against local Git upload-pack and receive-pack processes on the host.
3. Add HTTPS and SSH adapters using CorgOS certificate and host-key verification. Keep credentials out of URLs, shell history and diagnostic logs.
4. Exercise an actual CorgOS source checkout, edit, commit and push with a disposable remote. Measure peak memory and on-disk use before increasing repository limits.
