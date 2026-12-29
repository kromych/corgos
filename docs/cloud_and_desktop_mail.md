# Cloud storage and desktop mail on CorgOS

**Proposed work, December 2026.** Start with a desktop inbox for mailbox.org and a OneDrive file copy. Both need a way to run network operations without blocking input or painting. The mail client can reuse existing protocols, and Microsoft supports sign-in on a separate device.

Each range assumes one engineer familiar with CorgOS, test accounts, both supported CPU architectures and a working provider registration. Ranges cover implementation, error handling, documentation and tests. Provider review, account approval and waiting for external decisions are outside the estimates. The two tracks can ship independently.

## Cloud files

A first version would let someone sign in, browse folders in the desktop file explorer, copy files to and from Home, create directories and resume interrupted transfers. Estimate **9–15 engineer-weeks** for OneDrive, Dropbox and Google Drive together if the sign-in route is available.

| Work | Additional effort | Main dependencies |
| --- | ---: | --- |
| Shared client and file explorer | 4–6 weeks | Reuse [streamed HTTPS downloads](../corgos/net/src/http.rs). Add account selection, private token storage, refresh and logout, upload progress, cancellation, pagination, retry and conflict prompts. Keep network waits off the desktop event loop. |
| OneDrive | 1–2 weeks | [Microsoft Graph files](https://learn.microsoft.com/en-us/graph/api/resources/onedrive), [resumable uploads](https://learn.microsoft.com/en-us/graph/api/driveitem-createuploadsession?view=graph-rest-1.0) and [device authorization](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code). Test personal accounts first. |
| Dropbox | 1–2 weeks | [OAuth with PKCE](https://docs.dropboxapi.com/dropbox-api/docs/oauth), [folder cursors and upload sessions](https://www.dropbox.com/developers/documentation/http/documentation). Decide whether to request app-folder or full Dropbox access. |
| Google Drive | 3–5 weeks | [Installed app sign-in](https://developers.google.com/identity/protocols/oauth2/native-app), [resumable uploads](https://developers.google.com/workspace/drive/api/guides/manage-uploads) and export of native Google documents. Broad listing needs [restricted Drive scopes](https://developers.google.com/workspace/drive/api/guides/api-specific-auth). The narrower drive.file scope covers selected or app-created files. |
| iCloud Drive | 2–4 days for feasibility | Apple's [CloudKit](https://developer.apple.com/icloud/cloudkit/) is organized around app containers. I found no supported general-purpose API for browsing a user's whole iCloud Drive from CorgOS. An app-specific store or a companion on a Mac would be a separate deliverable. |

Two issues affect the schedule.

- **Sign-in.** Sniff cannot run the full JavaScript sign-in pages. Prototype the provider-approved browser handoff before promising Google support. Google's [device authorization flow](https://developers.google.com/identity/protocols/oauth2/limited-input-device) supports a limited set of scopes. The estimates assume a supported sign-in path. Developing a general browser engine is outside scope.
- **Sync.** Add about **8–14 weeks** for a durable two-way sync engine across the three services. It needs an offline change journal, a rename and delete policy, remote changes, collision handling, crash recovery and quota limits. A mounted filesystem with random access and writeback adds another **6–10 weeks** if required. Start with explicit copies to avoid silent conflicts.

## Desktop mail

The [current command](../corgos/user/apps/src/bin/pawpost.rs) lists recent inbox messages, reads by UID and submits text mail. Its [protocol client](../corgos/user/apps/src/bin/mail/protocol.rs) implements implicit TLS on IMAP 993 and SMTP 465 with IMAP LOGIN and SMTP AUTH PLAIN. Its [MIME support](../corgos/user/apps/src/bin/mail/text.rs) is text-oriented. These are useful foundations. Live provider interoperability still needs verification.

| Work | Additional effort | What it includes |
| --- | ---: | --- |
| Desktop inbox, reader, reply and compose | 3–5 weeks | Share the console code, run network work in a separate process, support manual refresh, draft recovery, errors and cancellation. Start with one account at a time and text bodies. |
| mailbox.org | 1–3 days | The [published ports](https://kb.mailbox.org/en/private/e-mail/e-mail-configuration/) match the command. Add a preset, verify login and test sending and receiving. Accounts using two factors need an [application password](https://kb.mailbox.org/en/private/security-and-privacy/application-passwords-for-external-programs/). |
| iCloud Mail | 1–2 weeks | [Apple's settings](https://support.apple.com/en-us/102525) call for IMAP 993, an app-specific password and SMTP 587. Implement mandatory STARTTLS, certificate verification and a fresh EHLO before authentication. |
| Gmail | 2–4 weeks | [IMAP and SMTP](https://developers.google.com/workspace/gmail/imap/imap-smtp) support the existing ports. Implement [OAuth and XOAUTH2](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol), token renewal, revocation and policy checks. A narrower trial with an [eligible app password](https://support.google.com/accounts/answer/185833) could take 1–3 days. |
| Proton Mail | 3–5 days for feasibility | [Proton Mail Bridge](https://proton.me/mail/bridge) provides local IMAP and SMTP for paid accounts on supported platforms. CorgOS lacks a native Bridge distribution. First verify whether a supported Bridge environment can work with the client. A native port needs separate investigation. |

Allow **roughly 7–12 weeks** for the text desktop client plus mailbox.org, iCloud Mail and Gmail if sign-in is resolved. Reuse Google account handling across mail and Drive, with separate consent for each service. Add **4–8 weeks** for multiple folders, attachments, background refresh, offline search and local caching. HTML rendering and remote content need a separate privacy and rendering design.

## Delivery order and acceptance tests

Each milestone uses the estimates above. The feasibility checks for Apple file access and Proton are independent. Run them early, before promising either provider.

1. **Shared desktop worker.** Use the [Matrix worker](../corgos/user/apps/src/bin/matrix/worker.rs) as a starting point. Give each job a request ID, account, bounded payload, cancellation and terminal status. Keep credentials out of command lines, logs, history and UI messages. Run the worker as the signed-in user. A blocked DNS or TLS request must leave the desktop responsive. Closing the window cancels the job, and a late reply cannot update a newly opened account.
2. **Mail with mailbox.org.** Extract the protocol and MIME code for use by both front ends. Preserve the CLI. Handle IMAP mailbox identity and UID validity across reconnects. Show a clear error for messages above the current 256 KiB limit. Test inbox, read, reply and compose against disposable IMAP and SMTP fixtures, then send to and receive from a test account. If the connection fails after submission and delivery is uncertain, keep the draft and ask before resending.
3. **OneDrive copies.** Complete device sign-in, list a paginated folder and transfer files in both directions. Write downloads to a private temporary file on the destination filesystem, verify size and available content checks, then publish without overwriting an existing name. Bind resume state to account, remote object and revision. Test interruption, quota exhaustion, changed remote content, duplicate names, cancellation, expired grants and logout.
4. **Other providers.** Implement iCloud Mail and Dropbox independently. For Google, validate the supported browser handoff and minimum scopes with a test registration first. If only selected files are accessible, label the view accordingly. Test that disconnecting Gmail leaves an independently authorized Drive account usable. Verify each service with its own test account before advertising support.
5. **Decide on background work.** Start sync or offline mail only after explicit copies and manual refresh survive restarts, the user can remove local account state, and conflicts have a documented recovery path. Keep live RAM-only sessions ephemeral. On disk, require an explicit decision to remember an account and a suitable private credential store.

Run the protocol fixtures on the host and the desktop flows in both x86-64 and ARM64 guests. Keep live accounts and service credentials out of automated test images. Check interrupted transfers and a full destination on disposable disks. A passing fixture alone does not establish provider compatibility.
