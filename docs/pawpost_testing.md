# PawPost for the terminal and desktop in CorgOS 0.3.0

This record covers the implementation and checks for [0.3.0](release_030.md). See [cloud storage and desktop mail](cloud_and_desktop_mail.md#desktop-mail) for related work.

## Delivery status

Start PawPost from the desktop menu, with `desktop --pawpost` or with `pawpost tui`. The `mail` and `desktop --mail` aliases preserve existing scripts. The [user guide](mail.md) describes the implemented clients.

Both interfaces now use the same interactive model, verified transport and file operations. A fresh worker inherits a request and returns bounded display data over one pipe. Cancelling an operation stops the worker. The one-shot text commands retain their original implementation.

The first release uses bounded whole-message fetches. Saving rechecks the mailbox identity and selected bytes before publication. Sending verifies the file against its original digest. Drafts live in memory for the session. Partial IMAP fetches, streaming MIME, reopening saved drafts, cleanup after abrupt power loss, OAuth and Proton Bridge are follow-up work. The test fixture verifies authenticated transfers. The public endpoint tests stop before sign-in.

## Original command-line client

The [command](../corgos/user/apps/src/bin/pawpost.rs) still accepts `mail list`, `mail read` and `mail send`. Their [protocol client](../corgos/user/apps/src/bin/mail/protocol.rs) uses implicit TLS, read-only IMAP EXAMINE and BODY.PEEK, and SMTP AUTH PLAIN. The 256 KiB whole-message limit and [text renderer](../corgos/user/apps/src/bin/mail/text.rs) apply to these one-shot commands.

## One backend, two interfaces

The terminal and [desktop](../corgos/gfx/src/desktop/mail.rs) use a [shared model](../corgos/gfx/src/mail.rs). The [worker](../corgos/user/apps/src/mail.rs) runs one operation per fork. The parent handles input and can cancel a pending operation. The [protocol library](../corgos/net/src/mail.rs) handles IMAP, SMTP and MIME.

Both clients list up to 50 messages, preserve read flags when opening mail and ask for confirmation before sending. A lost acknowledgement after submission can mean the server accepted the message. Both clients report uncertain delivery and leave the retry decision to the user.

## Sign-in and public servers

| Profile | Incoming and submission | Acceptance condition |
| --- | --- | --- |
| Manual | IMAP 993 and SMTP 465 with implicit TLS, or SMTP 587 with required STARTTLS. Allow explicit alternate ports with a specified TLS mode. | Support negotiated password mechanisms over verified TLS. Report unsupported authentication, clock, certificate and transport failures separately. |
| [mailbox.org](https://kb.mailbox.org/en/private/e-mail/e-mail-configuration/) | `imap.mailbox.org:993`, `smtp.mailbox.org:465`. Use the primary address for both. | Prefer a revocable [email app password](https://kb.mailbox.org/en/private/security-and-privacy/e-mail-password/) enabled for both protocols. [Two-factor accounts require an app password](https://kb.mailbox.org/en/private/security-and-privacy/application-passwords-for-external-programs/). |
| [iCloud Mail](https://support.apple.com/en-us/102525) | `imap.mail.me.com:993`, `smtp.mail.me.com:587`. IMAP usually takes the local part and can take the full address. SMTP takes the full address. | Require STARTTLS and an [app-specific password](https://support.apple.com/en-us/102654) from an Apple Account with two-factor authentication. Let the user choose the IMAP name explicitly. |
| [Gmail](https://developers.google.com/workspace/gmail/imap/imap-smtp) | `imap.gmail.com:993`, `smtp.gmail.com:465` with implicit TLS. | The preset uses an [app password](https://support.google.com/accounts/answer/185833) where two-step verification and account policy permit it. Never ask for the primary Google password. OAuth is separate work. |
| [Proton Mail](https://proton.me/mail/bridge) | Receiving requires a local Bridge for a paid account. Proton publishes Bridge for Linux, macOS and Windows. | No native CorgOS Bridge is established. Treat a compatible local Bridge, its private credentials and scoped certificate trust as a separate feasibility task. Keep it on loopback. [SMTP submission tokens](https://proton.me/support/smtp-submission) for eligible paid custom domains only cover sending. |

For [SMTP STARTTLS](https://datatracker.ietf.org/doc/html/rfc3207), read the greeting and EHLO, require STARTTLS and a successful 220 response, then upgrade that same socket. Reject leftover plaintext. Discard all previous capabilities and issue EHLO again inside verified TLS. Require an advertised authentication method. For IMAP, obtain capabilities before choosing LOGIN or SASL and respect LOGINDISABLED. Never fall back to cleartext, skip certificate or hostname checks, or authenticate after a failed upgrade. Investigate handshake gaps in the shared TLS library with reproducible fixtures and established implementations.

Full Gmail support needs [XOAUTH2](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol) for both protocols, the full mail scope, a registered client and applicable Google verification. Prototype an approved [desktop browser and loopback redirect](https://developers.google.com/identity/protocols/oauth2/native-app) with PKCE and state, token refresh, denial and revocation. Sniff cannot complete the full sign-in pages. The [limited-device flow](https://developers.google.com/identity/protocols/oauth2/limited-input-device) offers restricted scopes. Do not promise this route or collect pasted account passwords as a substitute.

### Credentials and privacy

The [terminal](../corgos/user/apps/src/bin/pawpost.rs) and [desktop](../corgos/user/apps/src/bin/desktop.rs) disable core dumps before starting a mail session. A forked worker inherits the request in memory. Credentials stay out of command arguments, files and the return pipe. Signing out discards session state. A remember-password option would require separate credential storage and revocation.

## Attachment handling

The [interactive limits](../corgos/net/src/mail.rs) are one recipient, 256 KiB of text, eight outgoing files, 10 MiB of decoded file data and 16 MiB per encoded message. The server can impose a lower limit.

- **Read and save.** The [worker operations](../corgos/user/apps/src/mail/operations.rs) fetch the whole message and recheck mailbox identity and attachment contents before saving. The [file layer](../corgos/user/apps/src/mail/files.rs) publishes the selected bytes without replacing an existing name. A crash can leave a hidden `.mail-*.part` file.
- **Attach and send.** The file layer accepts regular files and rejects symlinks in the source path. It checks the selected file's digest again before submission. Only the basename appears in the message.
- **Display.** Both interfaces show plain text. They leave remote content, HTML rendering and archive extraction disabled.

## Release checks

The [local fixture](../tools/mail_fixture.py) supplies isolated IMAP and SMTP servers. The [guest suite](../tools/test_mail.py) exercises authenticated attachment transfers, cancellation and delivery errors. Keep local fixture credentials and trust roots out of release images.

**Authorized provider checks.** Keep real accounts outside CI and images. With explicit permission for the account, recipient and send, use designated test mailboxes and harmless generated files. Confirm submission and independent arrival, unchanged read flags, both directions of attachment transfer, rejection after revocation and successful sign-out. Record provider, sign-in method, architecture, build, sizes, hashes and outcome without identifiers or content. Require a real round trip before advertising a provider as working. If live access is unavailable, publish only the offline result and list the unverified routes.

## Reproduce the checks

Run `python3 -Bu tools/test_mail.py` for both disposable guest architectures. The fixture uses a private test CA and a local IMAP and SMTP server. The test submits only to the fixture. It checks incoming binary data, exclusive saving, reply handling, implicit TLS, required STARTTLS, rejection, interrupted acknowledgement and cancellation. The x86-64 test also drives the graphical client with a virtual USB keyboard.

An optional `cargo test -p corgos_net --test mail_interop -- --ignored --nocapture` checks the three public profiles' documented greetings and TLS handshakes. It neither signs in nor sends messages.

The TLS checks reached all six public endpoints, including the SMTP upgrade for iCloud. Authenticated delivery with provider accounts remains unverified. The local fixture verified terminal attachment round trips on x86-64 and AArch64 and the graphical workflow on x86-64.
