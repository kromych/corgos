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

## Local remotes

```sh
corgit clone /home/corgi/source.git checkout
echo hello > checkout/note
corgit -C checkout commit --author 'Dev <dev@example.org>' -m 'Add note' note
corgit -C checkout branch review main
corgit init --bare sink.git
corgit -C checkout push ../sink.git review
corgit -C sink.git show-ref
```

Use an existing repository with a `main` branch for the source. Clone reads loose objects and indexed packs, copies local branches and tags, checks out the current commit and creates a Git index. Use `clone --bare` to skip checkout. Push accepts an explicit bare repository and updates the same branch name only if it can fast-forward. See the [storage limits](../corgos/git/Readme.md) for pack, delta and checkout bounds.

Pass each file to commit explicitly, relative to the repository root. Use your own name and email. Corgit uses the system clock in UTC and checks the current branch and index while holding locks. It accepts new or changed regular files. Removing files, merging and staging a separate set of changes are outside this command. If the branch advances but publishing the index fails, keep the reported commit ID and inspect `.git/index.lock` before continuing.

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

Corgit uses Git's v0 SHA-1 protocol. The client validates the full advertisement before listing refs and checks the pack checksum, delta limits and object graph before publishing fetched refs. Fetch requests complete history without sending local object IDs. Incoming packs are expanded into loose objects. Push compresses individual objects without deltas, omits advertised tips and can reuse unchanged objects from the old branch's tree. A large initial push can exceed the size of a native Git pack.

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

## Storage and limits

Use a private repository with stable paths. On CorgOS, use ext2 for persistent work or `/tmp` for experiments that may disappear on reboot. The directory listing format can truncate names at 63 bytes. Corgit refuses ambiguous names and limits each component to 62 bytes, including the `.lock` suffix when it needs one. This limit applies to the CorgOS adapter.

A writer creates a sibling lock file exclusively, writes and flushes the contents and checks the destination while it holds the lock. Publishing the completed file uses a same-directory rename. A competing writer leaves an existing lock alone. If interrupted, check for an active writer before inspecting or removing a stale lock.

The CorgOS VFS serializes rename operations. Ext2 stages the directory, inode and allocation changes, coalesces repeated writes and restores the original blocks after a recoverable write error. The staging limit is 256 distinct filesystem blocks. FAT does not support this publication operation. A successful rename makes the new file visible to subsequent opens. Readers with an open descriptor keep the old contents. A power failure or a device that stops accepting writes can still require filesystem recovery.

## Next steps toward self-hosting

Measure peak memory and on-disk use with a full CorgOS checkout in a guest. For larger repositories, add incremental fetch negotiation and a streaming pack index before increasing transfer limits.
