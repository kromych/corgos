# Corgit

Corgit uses the same Git object and reference code on CorgOS and the build host. It works in a repository root or a directory selected with `-C`. It does not run Git or shell commands on behalf of a repository.

On a terminal, Corgit highlights branches, remote names, commit IDs, status codes and patches. Staged changes and added lines are green. Unstaged changes, untracked files and removed lines are red. Pipes and files get plain text by default. Use `corgit show --color=always | less -R` with a host pager that supports ANSI colors, or `corgit --no-color show` to disable color. The host also honors `NO_COLOR` and `TERM=dumb`. Raw blobs, porcelain status and NUL-delimited records keep their original bytes.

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

## Stage and review changes

An ordinary Git index in `.git/index` holds the selected blob IDs and modes. Use your own name and email. These settings apply only to this repository.

```sh
corgit -C work config user.name Dev
corgit -C work config user.email dev@example.org
corgit -C work add note
echo later > work/note
corgit -C work status --porcelain
corgit -C work diff --cached
corgit -C work diff
corgit -C work commit -m 'Add note'
corgit -C work show HEAD:note
```

The commit contains `hello`. The working file still contains `later`. The first status column compares the index with HEAD and the second compares the working file with the index. Use `diff --stat` for a summary. `add DIR` scans a directory, `add -u` updates tracked files and `add -A` includes new files and deletions. Use literal paths relative to the repository root. Directory scans apply common `.gitignore` and `.git/info/exclude` rules. Corgit does not run filters or hooks.

Use `restore --staged PATH` to unstage a change. **`restore PATH` overwrites the working file with the staged version.** Use `rm --cached PATH` to stop tracking a file, `rm PATH` to also remove it, or `mv OLD NEW` to move a clean tracked regular file. Passing files directly to `commit` takes the named working files and preserves unrelated staged changes. Use `commit --amend -m MESSAGE` to replace the last commit with the current index and a new message.

## Branches and tags

Continue in the same directory. The first command below commits the later edit. An explicit `--author` overrides the repository identity.

```sh
corgit -C work commit -m 'Update note' note
corgit -C work checkout -b review
echo more > work/details
corgit -C work commit --author 'Dev <dev@example.org>' -m 'Add details' details
corgit -C work checkout main
corgit -C work merge --ff-only review
corgit -C work tag -a v1 --author 'Dev <dev@example.org>' -m 'First version'
```

Use `branch` or `tag` without a name to list them. `branch NAME [REV]` creates a branch without switching. `switch NAME` and `checkout NAME` switch branches. To inspect a tag or commit, use `checkout --detach REV`. Create a branch before making new commits. `branch -d NAME` checks that HEAD contains the branch. `branch -D NAME` can discard unmerged commits. Neither removes the current branch. `tag -d NAME` deletes the named tag.

## Inspect history and recover a branch

```sh
corgit -C work log --oneline -n 10
corgit -C work log --first-parent -- note
corgit -C work show HEAD
corgit -C work rev-list --count HEAD~2..HEAD
corgit -C work ls-tree -r --name-only HEAD
corgit -C work reflog -n 5
```

`log` walks commit parents. `reflog` lists local movements of HEAD or a branch, newest first. `HEAD^2` selects the second parent of a merge, `HEAD~2` follows the first parent twice and `HEAD@{2}` selects an earlier local tip. Use `branch saved 'HEAD@{1}'` to keep a previous tip before moving a branch. `reset --soft REV` moves an attached branch while keeping the index. `reset --mixed REV` also resets the index. Neither overwrites working files. Deleting a branch removes its branch log. Reflogs are local and do not contain unstaged file contents.

Use `ls-files --stage` to inspect the index. `read-tree REV` replaces the index and `write-tree` writes its tree. `update-index --refresh` rechecks tracked files and updates cached stat information. `commit-tree TREE -m MESSAGE` creates a commit object without moving a branch. For scripts, `cat-file --batch` accepts one revision per input line and writes a header, the raw object bytes and a newline. `--batch-check` writes only headers. Use `--buffer` for bulk reads. On Unix hosts long runs of full object IDs can use up to four workers sharing an index and open pack files. Replies stay in request order. CorgOS uses the serial reader.

## Local remotes

```sh
corgit init --bare sink.git
corgit -C work push ../sink.git main
corgit -C work push ../sink.git v1
corgit clone sink.git checkout
corgit -C checkout remote -v
corgit -C checkout branch -a
corgit -C checkout fetch origin main
corgit -C checkout rev-parse FETCH_HEAD
corgit -C checkout rev-parse origin/main
```

Clone reads loose objects and indexed packs, copies local branches and tags, checks out the current commit and creates a Git index. Use `clone --bare` to skip checkout. See the [storage limits](../corgos/git/Readme.md) for pack, delta and checkout bounds.

Local push writes to a bare repository under the same ref name. Use a directory or a configured remote. A path such as `./backup` always names a directory, even if a remote named `backup` exists. If a branch and tag share a name, use the full name, for example `refs/tags/v1`. By default a push can create a ref or advance a branch by fast-forward. To replace a known tip use `push --force-with-lease=OID DEST REF`, substituting the full expected destination ID. An empty lease requires an absent destination ref. `--force` can discard history without checking your expected ID. Corgit still refuses an update if the destination changes during transfer.

When a previous branch tip is available, local transfers compare the trees of changed directories and skip matching entries. A one-file update can stop at the old commit without reading its history or copying unchanged subtrees.

### Full history from a local mirror

Use `--packed` with a trusted local Git repository whose objects are all in packs. Stop writes and repacking while cloning. The destination gets independent copies of the packs, indexes, local branches and tags. This includes every object in the packs, even objects no branch or tag can reach. Only copy mirrors whose entire contents you may keep.

```sh
corgit clone --packed /mirror linux
corgit -C linux checkout --detach v7.3-rc3
corgit -C linux switch master
```

Check the source with `git fsck --connectivity-only` on the host. Use `git count-objects -v` to check for loose objects. A fully packed mirror has `count: 0`. The copy checks both file hashes and the refs before publishing HEAD. It trusts the source for historical connectivity. If the operation stops before HEAD appears, discard the incomplete destination and retry in a new directory.

For two current Linux checkouts, plan for at least 24 GiB of free space and 210,000 free inodes in addition to the source. The filesystem must support case-sensitive names and symbolic links. On CorgOS run `ulimit -a` before starting. Both an HTTPS fetch and a local packed clone can write a single multi-gigabyte pack. The ordinary user's default limit is 64 MiB per file. To allow 8 GiB per file for `corgi`, run `sudo ulimit -U corgi -f 8192`. This takes effect immediately and persists in `/etc/limits.conf`. Retry a failed clone as the original user in a new directory. Use `sudo dmesg --limits` to check for refused writes. The guest benchmark grants `corgi` 8 GiB per file and 1 GiB of memory on its disposable disk.

## Merge and rebase

`fetch SOURCE [REF]` writes `FETCH_HEAD` without changing your current branch or working files. `pull SOURCE [REF]` fetches and attempts a fast-forward of the current branch. When branches diverge, choose how to integrate them.

- `merge --author 'Dev <dev@example.org>' -m 'Integrate review' review` creates a two-parent commit if needed. Add `--no-ff` after `merge` to create it even when the branch can fast-forward.
- `rebase --author 'Dev <dev@example.org>' main` replays the current branch's linear commits onto `main`. It preserves each author's name, timestamp and message. Your identity becomes the committer. Rebase can change commit IDs. It refuses merge commits and signed or nonstandard headers in the replay range.

Checkout, merge and rebase require an unstaged v2 index matching HEAD. They refuse to overwrite local edits or untracked files in the affected paths. A merge can combine changes to different paths or separated lines in the same text file. By default a conflict stops the command before it moves the branch or changes your files. After a successful integration, `ORIG_HEAD` names the previous tip.

### Resolve conflicts

Use `merge --resolve` or `rebase --resolve` to pause on conflicting regular files. A pause returns an error so a script cannot treat the operation as complete. The branch, active index and working files stay in place. Run these commands from the repository root. The example assumes an identity set with `config` and a conflict in `src/main.c`.

```sh
corgit merge --resolve -m 'Merge topic' topic
corgit status
corgit ls-files -u
corgit resolve --markers src/main.c > main.edit
```

Choose a **new** scratch filename. Edit `main.edit`, remove the conflict markers and set the executable bit if needed. The next command records the contents and mode of that scratch file. Resolve each remaining conflict, then continue.

```sh
corgit resolve --file main.edit src/main.c
corgit status
corgit merge --continue
```

Use `resolve --show-base PATH`, `--show-ours` or `--show-theirs` to inspect one version. To select it directly, use `resolve --ours PATH` or `resolve --theirs PATH`. Use `resolve --delete PATH` to drop the file. For binary files, select one side or supply a separate file. Text templates show conflicting hunks with the common base when possible. Large or missing inputs can produce a whole-file template.

For a merge, ours is the current branch and theirs is the incoming branch. During `rebase --resolve main`, ours is the new base plus commits replayed so far and theirs is the original commit being replayed. `rebase --continue` can stop at another conflict. `merge --abort` or `rebase --abort` discards the pending operation and leaves your working files and scratch files alone.

Corgit keeps pending entries in `.git/CORGIT_RESOLVE`. Avoid pruning objects during a pause. Continuing checks the branch, index and affected paths again. Conflicts involving symlinks, submodules or file/directory collisions still stop without starting a resolution.

## HTTPS and SSH remotes

Use the repository URL for `ls-remote` and `clone`. A working clone records `origin` in its own Git configuration and creates `origin/BRANCH` for each imported branch. Its current branch tracks the corresponding branch on `origin`. A bare clone skips tracking refs. A filtered bare clone still records the origin that promises the omitted blobs.

```sh
corgit ls-remote https://github.com/kromych/corgos.git
corgit clone https://github.com/kromych/corgos.git corgos
corgit -C corgos remote get-url origin
corgit -C corgos fetch
corgit -C corgos rev-parse '@{upstream}'
corgit -C corgos pull
```

Use `remote add NAME URL` to register another repository and `remote -v` to inspect its fetch and push URLs. The listing includes separate push URLs configured by Git. Corgit still refuses to push through a remote with push overrides. These settings also work for local paths.

`branch -a` lists local and remote-tracking branches. `branch -r` lists only remote-tracking branches. Both read the local repository. To see the server's current refs, run `ls-remote URL`.

### Clone with submodules

A plain clone leaves submodule directories empty. Use `--recurse` or `--recurse-submodules` to populate them. For example, CorgOS records the URL `https://github.com/kromych/edk2-uefi` in [`.gitmodules`](../.gitmodules). The parent tree pins the commit to check out in `edk2-uefi`.

```sh
corgit clone --recurse https://github.com/kromych/corgos.git corgos-full
corgit -C corgos-full/edk2-uefi rev-parse HEAD
```

Each submodule gets a detached HEAD at its pinned commit. Corgit reads each committed `.gitmodules` file and follows up to 128 submodules in total, at most eight levels deep. Recursion requires a working tree and excludes `--auth-file`. The options `--depth`, `--filter=blob:none` and `--packed` apply only to the top-level repository. If a child fails, the parent and earlier children can remain on disk.

Relative URLs such as `../lib.git` resolve from the parent repository URL. HTTPS children must stay on the same host and port. SSH children must keep the same user, host and port or use anonymous HTTPS on the same host. Only a local source can name another local repository. Recurse from local sources you trust, since they can also name absolute paths and HTTPS URLs.

### Smaller HTTPS clones

Use `--depth N` for recent history on the default branch. Corgit records the shallow boundary in the Git directory. History walks and parent expressions stop there even if older objects are available locally. Even a depth-one Linux pack exceeds the ordinary 64 MiB file limit on CorgOS. Check [the file size limit](#full-history-from-a-local-mirror) first.

```sh
corgit clone --depth 1 https://github.com/torvalds/linux.git linux
corgit clone --bare --filter=blob:none https://github.com/torvalds/linux.git history.git
corgit clone --depth 10 --filter=blob:none https://github.com/kromych/corgos.git recent
```

Use `--filter=blob:none` to omit historical file contents. A working clone requests missing blobs for the initial checkout in groups of up to 8,192 IDs. A bare clone skips that step. Corgit records the server as a Git promisor remote.

`show REV:PATH` and `cat-file` retrieve missing file contents from the recorded HTTPS origin. `checkout` and `switch` group the missing files they need into requests and verify the responses before replacing any paths. Downloaded blobs stay available offline. These reads use anonymous HTTPS only. They never send an authorization file or start SSH. Choose a full clone for private repositories that require authentication on every read or for offline access to all revisions.

```sh
corgit -C recent show HEAD~1:Readme.md
corgit -C recent cat-file -s HEAD~1:Readme.md
corgit -C recent checkout --detach HEAD~1
```

Both options require an HTTPS server advertising the corresponding Git protocol v2 features. If the server lacks support, Corgit stops before downloading the history.

To move a shallow boundary back by five generations, run `fetch --deepen 5`. To retrieve all remaining history, run `fetch --unshallow`. These operations leave the current branch and worktree in place. In a filtered repository they retain `blob:none`, so older file contents still download on demand.

```sh
corgit -C recent fetch --deepen 5 origin main
corgit -C recent fetch --unshallow origin main
```

Use an explicit HTTPS URL with `--auth-file` when deepening. Corgit checks the newly exposed parent links and validates the replacement boundaries before changing `.git/shallow`. An interrupted transfer leaves the previous boundaries intact. A failed command can leave verified objects on disk for the next attempt.

To publish a new branch and record its upstream, use `push -u NAME BRANCH`. Subsequent `fetch`, `pull` and `push` commands can use that upstream.

Fetch requests one branch or tag. A named branch fetch updates both `FETCH_HEAD` and `refs/remotes/NAME/BRANCH`. An explicit URL or path updates only `FETCH_HEAD`. With a remote name and no ref, Corgit requests the current branch's upstream on that remote if configured, otherwise the remote `HEAD`. Use `refs/heads/NAME` or `refs/tags/NAME` to disambiguate. Pull then checks the worktree and attempts a fast-forward. If this step fails, the fetched tip remains available for inspection.

### HTTPS

Use `https://HOST[:PORT]/PATH` with a valid server certificate and a correct clock. CorgOS uses the system trust store. It permits same-origin HTTPS redirects during discovery. Use the canonical repository URL since the client never replays a POST. The host adapter uses curl with certificate verification and refuses redirects.

To authenticate, place one HTTP header of the form `Authorization: Bearer TOKEN` or `Authorization: Basic BASE64` in a private regular file outside the checkout. Basic uses the base64 encoding of the username, a colon and the access token. Use a private directory and file mode `0600` or `0400`. On CorgOS, the file must belong to the caller. Keep credentials out of URLs, commands, logs and remote-controlled directories. Use the file only with its intended server.

```sh
corgit --auth-file /home/corgi/.git-auth -C checkout push https://git.example.org/team/project.git review
```

### SSH

Use `ssh://[USER@]HOST[:PORT]/PATH` for an absolute path or `[USER@]HOST:PATH` for a path interpreted by the remote Git service. The default account is `git`. Corgit runs only `git-upload-pack` and `git-receive-pack` over a noninteractive channel. Repository paths may contain ASCII letters, digits, underscores, dots, plus signs, hyphens and slashes.

CorgOS reads an unencrypted OpenSSH P-256 key from `~/.ssh/id_ecdsa` and a separate host key file from `~/.ssh/corgit_known_hosts`. Here `~` means the account's home directory. Use mode `0700` on the directory and `0600` or `0400` on both files. Verify the server's public key independently before adding a line of the form `HOST ecdsa-sha2-nistp256 BASE64`. For a custom port use `[HOST]:PORT` in that line. Only exact, unambiguous pins are accepted. There is no password prompt or automatic enrollment.

On CorgOS, an SSH clone, fetch or push can continue through [SSH key re-exchange](https://www.rfc-editor.org/rfc/rfc4253.html#section-9). The client responds to a server request or starts an exchange after 1 GiB of combined traffic or one hour with an open channel. It verifies the same pinned host key each time and resumes the existing Git service without a second login. An exchange has a 30-second deadline. The 15-second socket wait and the overall transfer deadline still apply.

The host uses OpenSSH with strict host key checking and batch authentication. Set `CORGIT_SSH_CONFIG` to a trusted OpenSSH configuration file to select different identity and known-host files. Neither implementation forwards the SSH agent to the server.

```sh
corgit clone git@git.example.org:team/project.git checkout
corgit -C checkout pull git@git.example.org:team/project.git main
corgit -C checkout push git@git.example.org:team/project.git refs/heads/review
corgit -C checkout push git@git.example.org:team/project.git refs/tags/test
```

### Update checks and limits

A push updates one named branch or tag. Normal pushes refuse a branch rewind or replacement of an existing tag. Use `--force-with-lease=EXPECTED_OID` with the full expected remote object ID for an intentional replacement, or `--force-with-lease=` to require a new ref. `--force` skips those checks. All updates include the tip observed during discovery and require a positive status for the exact ref. The server can still refuse an update. If the connection ends after sending a push, check `ls-remote` before retrying.

Corgit requests Git protocol v2 for HTTPS discovery and cloning. Ordinary clones and `ls-remote` also accept v0. SSH, incremental fetches and pushes use v0. Repositories use SHA-1 object IDs. The client validates the full advertisement before listing refs and checks the pack checksum, delta limits and object graph before publishing fetched refs. A new HTTPS or SSH clone stores the received pack and a Git v2 pack index. Small incremental fetches add loose objects. Larger responses are indexed on disk. Before a new index becomes visible, the client verifies the pack checksum, object IDs and graph and flushes the new files.

For a full clone, servers can offer static packs through `packfile-uris`. Corgit requests these packs only for clones without an authorization file. It accepts fixed-length HTTPS downloads from the same origin and sends no credentials with those requests. The static downloads and their retries share one hour from the first request. If a transfer breaks after making progress, a strong ETag allows up to two retries with `Range` and `If-Range` during the same command. The server must return the exact remaining range with the original identity. Corgit checks each advertised pack ID, then validates links across the combined packs before writing refs. An ordinary upload-pack POST cannot resume this way.

For a v0 incremental fetch, Corgit can offer one previous commit with `have`. A shallow repository declares its shallow boundaries along with that offer. It uses a tracking ref for the requested branch or a matching earlier fetch from the same URL and branch. It does not list the user's private local branches to the server. If the server acknowledges that commit, every omitted object referenced by the incoming graph must be reachable from it. An unacknowledged transfer must supply the complete requested graph. The client does not request thin packs.

Push compresses individual objects without deltas, omits advertised tips and reuses unchanged paths in a known base tree. A large initial push can exceed the size of a native Git pack. Corgit prepares a large request in `.git/objects/pack/corgit-outgoing.lock` before transmission. Allow enough quota for that whole file. A push can visit up to 100,000 objects and process up to 512 MiB of decoded content including comparison directories. These limits apply even if the compressed request would be much smaller. A successful push to a named remote also updates the local tracking branch. If another writer prevents that last update, the server may already have the new commit. Fetch again to check the result. The tracking branch and `FETCH_HEAD` use separate locks and renames. An interrupted fetch can leave the tracking branch ahead of `FETCH_HEAD`.

Advertisements are limited to 2 MiB and 16,384 refs. Clone and fetch stream large packs to disk. A repository can hold up to 64 packs containing 32 GiB of data and 33,554,432 objects in total. Each decoded object can use up to 64 MiB, enough for the raw pflash images in the CorgOS firmware submodule. Indexing needs additional memory proportional to the number of records. Check available space and `ulimit -a` before a large clone. See the [storage limits](../corgos/git/Readme.md#bounds-and-exclusions).

On a terminal, Corgit prints `Cloning linux...` as soon as it starts a clone of `linux.git`. It shows the repository name without the server or parent directories. A network clone shows ref discovery and the wait for the pack before any pack bytes arrive. The host client counts seconds during both waits. CorgOS shows the wait time for HTTPS pack data.

On CorgOS, macOS and Linux, Corgit can start indexing a large pack while it arrives. It reads only pages the receiver has finished writing and waits for the transfer to finish before accepting the pack checksum. For packs with at least 4,096 objects and two independent offset-delta trees, workers can resolve several trees at once. Packs containing reference deltas use a serial pass.

On CorgOS, the receiver runs in a child process on multicore machines with at least 192 MiB of free RAM and a user memory limit of at least 192 MiB or no limit. After reception, Corgit can start two or three delta workers. It budgets 128 MiB for the parent and 288 MiB per worker against both free memory and the user limit. If it cannot start enough workers, it continues serially. The parent alone updates the index.

On macOS and Linux, up to four threads resolve deltas. A fresh checkout can also use four threads to decode blobs it still needs.

A working clone can reuse up to 8,192 blobs decoded while indexing and resolving deltas. The cache holds up to 8 MiB of file data. CorgOS keeps the blobs decoded in the parent process. A full clone verifies the pack and its object graph before writing the working tree.

With `--filter=blob:none`, Corgit verifies the checkout tree once. It groups up to 8,192 paths per request and asks for each missing blob once. After a pack passes verification, a worker can read and write the regular files at the end of the batch while the next pack arrives. If a batch contains only regular files from verified tip packs, all of them can overlap the next transfer. The main process handles directories, symbolic links and submodules. CorgOS writes serially for small groups or if a worker is unavailable.

If a checkout write fails, Corgit stops the next fetch before sending it or when the next response bytes arrive. A blocked network read still uses the transport timeout. Corgit waits for the writer to exit and reports its filesystem error. A failed clone may leave files from earlier verified batches. Corgit publishes the index and refs only after all batches succeed.

Each stage appears as it starts. One line updates about once a second with transfer speed and bytes received, then object or file counts during indexing, delta resolution and checkout. Stages lasting at least a second leave their elapsed time in the terminal. Redirecting standard output or standard error disables the progress display.

Every successful clone writes one `Clone stats` line to standard error, even when redirected. It totals elapsed time, files, refs and submodules across the whole clone. The network count covers compressed pack payloads and excludes protocol overhead. The written count covers logical bytes written to the Git directory (usually `.git`) and the working tree. The checkout figure is the working tree's share of that total. These counts do not measure physical disk I/O.

The `git-upload-pack` response for a clone or fetch has a one-hour deadline. A push has a five-minute exchange deadline. CorgOS allows two minutes between HTTPS pack reads so the server can prepare a large history. Other socket waits use 15 seconds and discovery has a 45-second deadline. The host stops an idle helper after five minutes. A failed transfer can leave unreferenced objects or an incomplete destination. Verify the remote tip before retrying an interrupted push.

## Storage and limits

Use a private repository with stable paths. On CorgOS use ext2 for persistent work and `/tmp` for disposable experiments. Corgit, `ls` and `rm` use paged directory listings with ext2 names up to 255 bytes. Ref components that need a `.lock` suffix have room for 250 bytes. With legacy servers the clients reject 63-byte names because the server may have truncated them.

A writer creates a sibling lock file exclusively, writes and flushes the contents and checks the destination while it holds the lock. Publishing the completed file uses a same-directory rename. A competing writer leaves an existing lock alone. If interrupted, check for an active writer before inspecting or removing a stale lock.

Corgit checks the branch and index under locks before publication. If the branch advances but the final index rename fails, keep the reported commit ID and inspect `.git/index.lock` before continuing. Checkout uses sibling backups for changed files. After an interruption check for `.corgit-*` files. See the [filesystem contract](../corgos/git/Readme.md#filesystem-contract) for recovery details.

Use ext2 for repository updates. FAT does not support the required rename operation. An ext2 rename can change up to 256 distinct filesystem blocks. After a rename, new readers see the updated file and existing readers keep the old contents. Power loss or a device failure can still require filesystem recovery.
