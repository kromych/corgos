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

## Storage and limits

During a network clone, Corgit reads objects from the pack it just verified. This avoids checking the loose object directories for every file. Opening the repository again uses the normal lookup and verification rules.

On CorgOS, Corgit uses `pread` to fetch a pack or index range in one request without changing the file offset. It falls back to seek and read if the POSIX server returns `ENOSYS`. The server uses one page for stat replies and omits the data window for path-only operations. The kernel updates contiguous shared page counts in one tree walk.

`status` and `diff` reuse parent directory checks while scanning adjacent tracked paths. The CorgOS client gets a regular file's type, mode and size from one `lstat` and verifies the contents, including the end of file. It cannot rely on second-resolution timestamps to detect a second edit of the same size.

On CorgOS a fresh checkout holds `.git/config` open. Staging a switch uses `.git/index.lock` instead. After each group of 128 files or 4 MiB, Corgit calls `fsync` on the open descriptor before starting the next file. CorgOS flushes the entire mount. The final flush and close must succeed before Corgit publishes the index or refs.

Use a private repository with stable paths. On CorgOS use ext2 for persistent work and `/tmp` for disposable experiments. Corgit, `ls` and `rm` use paged directory listings with ext2 names up to 255 bytes. Ref components that need a `.lock` suffix have room for 250 bytes. With legacy servers the clients reject 63-byte names because the server may have truncated them.

A writer creates a sibling lock file exclusively, writes and flushes the contents and checks the destination while it holds the lock. Publishing the completed file uses a same-directory rename. A competing writer leaves an existing lock alone. If interrupted, check for an active writer before inspecting or removing a stale lock.

The [reference publication model](../formal/src/models/ref_publication.rs) checks competing writers and a reader. It also models the branch, both reflogs and prepared index for an attached commit. A failure before the ref moves rolls the logs back. If the ref moves and the index rename fails, the model checks that the prepared index remains available. These checks assume cleanup succeeds after a recoverable error. They exclude power loss.

Corgit checks the branch and index under locks before publication. If the branch advances but the final index rename fails, keep the reported commit ID and inspect `.git/index.lock` before continuing. Checkout uses sibling backups for changed files. After an interruption check for `.corgit-*` files. See the [filesystem contract](../corgos/git/Readme.md#filesystem-contract) for recovery details.

The CorgOS VFS serializes rename operations. Ext2 stages the directory, inode and allocation changes, coalesces repeated writes and restores the original blocks after a recoverable write error. The staging limit is 256 distinct filesystem blocks. FAT does not support this publication operation. A successful rename makes the new file visible to subsequent opens. Readers with an open descriptor keep the old contents. A power failure or a device that stops accepting writes can still require filesystem recovery.

## Next steps toward self-hosting

Measure index construction on CorgOS with a full Linux pack. Track peak memory, writes and flushes alongside elapsed time. Conflict resolution for symlinks and file/directory changes is still open.
