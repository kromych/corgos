# PawPost for the terminal and desktop in CorgOS 0.3.0

**Proposed release plan.** A user should be able to sign in to a public mail server, find a message, save an attachment, reply with another file and confirm receipt from either interface. Start with mailbox.org and a manual IMAP/SMTP profile. Exercise the same path with iCloud and eligible Gmail accounts. Record each provider and sign-in method tested. This plan expands the [earlier desktop mail estimate](cloud_and_desktop_mail.md#desktop-mail).

## Delivery status

Start PawPost from the desktop menu, with `desktop --pawpost` or with `pawpost tui`. The `mail` and `desktop --mail` aliases preserve existing scripts. The [user guide](mail.md) describes the implemented clients. This document keeps the original plan for comparison.

Both interfaces now use the same interactive model, verified transport and file operations. A fresh worker inherits a request and returns bounded display data over one pipe. Cancelling an operation stops the worker. The one-shot text commands retain their original implementation.

The first release uses bounded whole-message fetches. Saving rechecks the mailbox identity and selected bytes before publication. Sending verifies the file against its original digest. Drafts live in memory for the session. Partial IMAP fetches, streaming MIME, reopening saved drafts, cleanup after abrupt power loss, OAuth and Proton Bridge are follow-up work. The test fixture verifies authenticated transfers. The public endpoint tests stop before sign-in.

## Original command-line client

The [mail command](../corgos/user/apps/src/bin/pawpost.rs) is a one-shot CLI. Keep `mail list`, `mail read` and `mail send`, their prompts and exit status. The [manual](../data/man/man1/pawpost.1) describes the current limits. These were the only mail interfaces at the start of this work.

- The [protocol client](../corgos/user/apps/src/bin/mail/protocol.rs) uses verified implicit TLS, IMAP LOGIN, read-only EXAMINE and BODY.PEEK, and SMTP AUTH PLAIN. It lists up to 50 recent messages, buffers a whole message up to 256 KiB and limits the session to 2 MiB of input. It logs out after a fetch. A UID alone does not identify a message across mailbox resets.
- The [text renderer](../corgos/user/apps/src/bin/mail/text.rs) handles encoded subjects and some multipart bodies. It converts the whole message to lossy UTF-8 and skips attachments. Keep its display filtering and text composition tests. Handle binary parts as bytes throughout.
- [net_client](../corgos/user/apps/src/net_client.rs) supplies IPv4 DNS, TCP, clock checks and strict TLS using the [system trust store](../corgos/user/apps/src/lib.rs). The [TLS provider](../corgos/net/src/tls.rs) offers TLS 1.3 with ChaCha20-Poly1305 and P-256 key exchange. Check actual handshakes early. A published port alone cannot establish compatibility.

## One backend, two interfaces

Move protocol parsing, streaming MIME, account validation and operations to `corgos_net::mail` behind the existing TLS feature. The [host tests](../corgos/net/tests/mail.rs) currently include the app sources by path. Convert them to test the shared module. Keep POSIX files, sockets, prompts and process management in `corgos_apps::mail`. Leave the graphics crate independent of networking.

| Shared contract | Behavior |
| --- | --- |
| Account | Keep one active account. Store a display label, sender, separate incoming and outgoing endpoints, TLS modes, user names and authentication methods. Bind credentials to approved endpoints. Changing a host or identity clears credentials and requires new consent. |
| Message | Identify a message by account, mailbox, UIDVALIDITY and UID. Identify an attachment by that key and its validated MIME section. Keep display headers separate from envelope addresses and wire bytes. |
| Operations | Connect, list a page, open, save a part, prepare a draft, attach or remove a file, submit, cancel and sign out. Return typed progress, bounded display data, terminal status and a safe reason for errors. Keep the CLI on the same operations. |
| Lifetime | Start a private worker under the signed-in user for each active client. Use two anonymous pipes and bounded, length-prefixed frames with a session generation and request ID. Allow one operation per session and drain both directions without blocking the UI. Never send whole attachments through the UI. |

Follow the [Sniff loader](../corgos/user/apps/src/sniff.rs) for child polling and reaping and the [Matrix worker](../corgos/user/apps/src/bin/matrix/worker.rs) for private descriptors. Close unrelated descriptors on spawn. Use monotonic deadlines for DNS, connect, TLS, authentication, commands and transfer progress. Check cancellation between chunks. On close or sign-out, close pipes, stop and reap a blocked worker after a bounded grace period, clear the session and ignore stale replies. An interrupted submission may still have been accepted.

### Terminal

Add `mail tui` with an account form, paged Inbox, reader, attachment list and compose view. Support arrows, paging, Enter, back, refresh, reply, attach, save, cancel and a visible send confirmation. Use the [nano terminal loop](../corgos/user/apps/src/bin/nano.rs) for input decoding, size changes and terminal restoration. Keep it usable at 80×24, on SSH and inside tmux. Show a path prompt and a final list of names and byte counts before sending.

### Desktop

Add Mail to the [Start menu and window model](../corgos/gfx/src/desktop/mod.rs). Implement layout, focus, mouse and keyboard actions and rendering in dedicated desktop modules. Poll the same worker from [desktop.rs](../corgos/user/apps/src/bin/desktop.rs). Use an inbox and reading pane when space permits, a single view when narrow, and explicit file pickers for Attach and Save As. Show transfer progress and cancel actions. A slow server must leave other windows, painting and input usable.

Both clients start with manual refresh, text reading, compose and reply to one recipient. Show the actual address, including a changed Reply-To, before sending. Validate reply headers, quote plain text and omit original attachments by default. Keep unsent edits during recoverable errors and prompt before discarding them. Offer an explicit private local draft save and reopen for text and headers. Require the user to reselect files after reopening. Defer background sync, HTML rendering, automatic read flags, server folder edits and persistent mailbox caches.

## Sign-in and public servers

| Profile | Incoming and submission | Acceptance condition |
| --- | --- | --- |
| Manual | IMAP 993 and SMTP 465 with implicit TLS, or SMTP 587 with required STARTTLS. Allow explicit alternate ports with a specified TLS mode. | Support negotiated password mechanisms over verified TLS. Report unsupported authentication, clock, certificate and transport failures separately. |
| [mailbox.org](https://kb.mailbox.org/en/private/e-mail/e-mail-configuration/) | `imap.mailbox.org:993`, `smtp.mailbox.org:465`. Use the primary address for both. | Prefer a revocable [email app password](https://kb.mailbox.org/en/private/security-and-privacy/e-mail-password/) enabled for both protocols. [Two-factor accounts require an app password](https://kb.mailbox.org/en/private/security-and-privacy/application-passwords-for-external-programs/). |
| [iCloud Mail](https://support.apple.com/en-us/102525) | `imap.mail.me.com:993`, `smtp.mail.me.com:587`. IMAP usually takes the local part and can take the full address. SMTP takes the full address. | Require STARTTLS and an [app-specific password](https://support.apple.com/en-us/102654) from an Apple Account with two-factor authentication. Let the user choose the IMAP name explicitly. |
| [Gmail](https://developers.google.com/workspace/gmail/imap/imap-smtp) | `imap.gmail.com:993`, `smtp.gmail.com:465` or 587 with required STARTTLS. | A limited trial can use an [app password](https://support.google.com/accounts/answer/185833) where two-step verification and account policy permit it. Never ask for the primary Google password. Label this route separately from OAuth. |
| [Proton Mail](https://proton.me/mail/bridge) | Receiving requires a local Bridge for a paid account. Proton publishes Bridge for Linux, macOS and Windows. | No native CorgOS Bridge is established. Treat a compatible local Bridge, its private credentials and scoped certificate trust as a separate feasibility task. Keep it on loopback. [SMTP submission tokens](https://proton.me/support/smtp-submission) for eligible paid custom domains only cover sending. |

For [SMTP STARTTLS](https://datatracker.ietf.org/doc/html/rfc3207), read the greeting and EHLO, require STARTTLS and a successful 220 response, then upgrade that same socket. Reject leftover plaintext. Discard all previous capabilities and issue EHLO again inside verified TLS. Require an advertised authentication method. For IMAP, obtain capabilities before choosing LOGIN or SASL and respect LOGINDISABLED. Never fall back to cleartext, skip certificate or hostname checks, or authenticate after a failed upgrade. Investigate handshake gaps in the shared TLS library with reproducible fixtures and established implementations.

Full Gmail support needs [XOAUTH2](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol) for both protocols, the full mail scope, a registered client and applicable Google verification. Prototype an approved [desktop browser and loopback redirect](https://developers.google.com/identity/protocols/oauth2/native-app) with PKCE and state, token refresh, denial and revocation. Sniff cannot complete the full sign-in pages. The [limited-device flow](https://developers.google.com/identity/protocols/oauth2/limited-input-device) offers restricted scopes. Do not promise this route or collect pasted account passwords as a substitute.

### Credentials and privacy

Default to a session-only secret. Use hidden terminal input and masked desktop fields with no clipboard copy, history, screenshots of values or ordinary text event logging. Pass secrets only over the private worker channel, erase transient buffers on every exit path and clear them on logout, lock or account change. Keep passwords, tokens, challenges, message bodies and file contents out of command arguments, environment variables, logs and diagnostics. Check [core dump handling](../corgos/user/servers/src/coredump_mgr.rs) before accepting real credentials. Provide process-level suppression of memory capture for secret-bearing processes and test it with synthetic values.

Save non-secret profiles only on request in an owner-only directory with mode 0700 and files with mode 0600. Use the same policy for explicit drafts. Live sessions stay ephemeral. A remember-password option requires a separate reviewed credential store with locking, deletion and revocation. Until then, prompt again on a new session.

## Attachment handling

Proposed initial limits are 256 KiB of body text, eight outgoing files, 10 MiB of decoded attachments per draft or selected download, and 16 MiB per encoded message. Check the server's advertised SIZE as well. Bound MIME nesting to eight levels, parts to 64, aggregate headers to 256 KiB and transfer chunks to 32 KiB. Use checked arithmetic and per-operation budgets. Return a specific limit error and keep the inbox usable. Measure peak memory on both guest architectures before finalizing the limits.

1. **Find parts.** Use [IMAP](https://datatracker.ietf.org/doc/html/rfc9051) EXAMINE, UID FETCH, RFC822.SIZE, BODYSTRUCTURE and selected headers. Handle quoted strings, literals, reordered attributes, unsolicited updates and expunges. On reconnect recheck UIDVALIDITY and invalidate obsolete rows. Fetch only the selected body or attachment by UID and BODY.PEEK section, in bounded ranges. Verify the UID, section, offset, literal length, bounds and tagged completion before trusting a result.
2. **Decode.** Parse [MIME encodings](https://datatracker.ietf.org/doc/html/rfc2045) incrementally across arbitrary chunk boundaries. Preserve binary bytes, handle Base64, quoted-printable and unencoded parts, and reject malformed or unsupported encodings. Prefer inline plain text for [multipart](https://www.rfc-editor.org/rfc/rfc2046.txt) messages. Show a clear placeholder for HTML-only mail. Never fetch remote content, run attachments or unpack archives. Filter terminal and bidirectional controls in all displayed headers and names.
3. **Save.** Treat [disposition filenames](https://datatracker.ietf.org/doc/html/rfc2183) and [encoded parameters](https://www.rfc-editor.org/rfc/rfc2231.txt) as hints. Reject path separators, absolute paths, dot components, controls and ambiguous names. Suggest a safe basename and require explicit destination selection. Stream into an exclusively created 0600 temporary file in the destination directory. Verify decoded length where available, flush and close, then publish without replacing an existing entry. Remove partial files on failure. Reconcile abandoned private temporaries after a crash without following links.
4. **Attach.** Open only a user-selected regular file through a path that rejects symlinks. Verify the opened file and bind the bytes to user confirmation using a private bounded snapshot. Reject changes during copying. Expose only the basename to the recipient. Clear snapshots on removal, send completion or draft discard. Verify [libposix](../corgos/user/libposix/src/lib.rs) and VFS support for race-free opens and same-directory no-replace publication early. Add missing primitives if needed. A path check followed by open or an overwriting rename does not suffice.
5. **Send.** Compute the encoded size before DATA. Stream multipart/mixed with a UTF-8 text part, safe folded headers, an unambiguous boundary and Base64 file parts on 76-character lines. Canonicalize CRLF and apply [SMTP transparency](https://www.rfc-editor.org/rfc/rfc5321.txt). Keep one Message-ID per submission. Report acceptance only after the final 250. An explicit rejection keeps the draft. If the final terminator may have reached the server and the response was lost, report **delivery unknown** and ask before any retry. A failed QUIT cannot undo acceptance.

## Order of work and release checks

These estimates are engineer-weeks for someone familiar with CorgOS. The TUI and desktop can proceed in parallel once the worker contract and deterministic fixtures exist. External account access, provider approval, a browser, a credential vault and a Bridge port are outside these estimates.

| Stage | Effort | Exit condition |
| --- | --- | --- |
| 1. Shared client and fixtures | 1–2 weeks | Preserve the CLI. Replay existing cases through the shared module. Define worker frames, typed results and limits. Identify filesystem, core dump and TLS dependencies. |
| 2. Transport and accounts | 1–2 weeks | Complete implicit TLS and required STARTTLS, session login, cancellation, diagnostics protection and provider presets. Prove no credentials cross a failed handshake. |
| 3. MIME and file transfers | 2–3 weeks | Read and send binary parts, implement safe file handling, handle uncertain submission and pass failure tests. |
| 4. Interactive clients | 1–2 weeks terminal, 2–3 weeks desktop | Both clients complete the same compose, receive, save and reply workflow with progress, cancel and recoverable drafts. |
| 5. Integration | 1–2 weeks | Pass both guest suites, update the [manual generator](../tools/gen_manpages.py), generated manuals and user instructions, and record verified public-server results separately. |

**Host tests.** Replay fragmented protocol transcripts with arbitrary splits, failed upgrades, bad clocks and trust chains, stale UIDs, malformed MIME, oversized literals, empty files, all byte values, Unicode filenames and duplicate names. Inject short writes, full disks, symlink changes, worker exit, cancellation, connection loss before and after DATA and a lost QUIT. Check exact bytes and bounded memory. Verify that no error includes synthetic secrets.

**Disposable guests.** Add `tools/test_mail.py` using the [temporary TLS fixture](../tools/fixture_tls.py) and isolated IMAP and SMTP servers with no relay or external delivery. Only the temporary CA certificate enters the test guest. In x86-64 and AArch64 guests, send from the TUI, read and save in Mail, then reply with a different file from Mail and save in the TUI. Compare lengths and SHA-256 digests independently. Exercise narrow screens, desktop scaling, keyboard and mouse input, slow responses, interrupted transfers, session switches, clean worker exit and terminal restoration. Verify file ownership, modes, no overwrite, no secret-bearing dumps and no fixture trust in release images.

**Authorized provider checks.** Keep real accounts outside CI and images. With explicit permission for the account, recipient and send, use designated test mailboxes and harmless generated files. Confirm submission and independent arrival, unchanged read flags, both directions of attachment transfer, rejection after revocation and successful sign-out. Record provider, sign-in method, architecture, build, sizes, hashes and outcome without identifiers or content. Require a real round trip before advertising a provider as working. If live access is unavailable, publish only the offline result and list the unverified routes.

## Reproduce the checks

Run `python3 -Bu tools/test_mail.py` for both disposable guest architectures. The fixture uses a private test CA and a local IMAP and SMTP server. The test submits only to the fixture. It checks incoming binary data, exclusive saving, reply handling, implicit TLS, required STARTTLS, rejection, interrupted acknowledgement and cancellation. The x86-64 test also drives the graphical client with a virtual USB keyboard.

An optional `cargo test -p corgos_net --test mail_interop -- --ignored --nocapture` checks the three public profiles' documented greetings and TLS handshakes. It neither signs in nor sends messages.

The TLS checks reached all six public endpoints, including the SMTP upgrade for iCloud. Authenticated delivery with provider accounts remains unverified. The local fixture verified terminal attachment round trips on x86-64 and AArch64 and the graphical workflow on x86-64.
