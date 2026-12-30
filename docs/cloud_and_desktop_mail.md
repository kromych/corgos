# Cloud storage and desktop mail on CorgOS

[PawPost](pawpost_testing.md#delivery-status) provides desktop and terminal mail in the 0.3.0 candidate. Cloud file access remains a proposal. Start with explicit OneDrive copies from the desktop file explorer.

The cloud estimates assume one engineer familiar with CorgOS, test accounts, both supported CPU architectures and a working provider registration. They cover implementation, error handling, documentation and tests. Provider review, account approval and waiting for external decisions are outside the estimates.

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

PawPost supports one account per session, manual refresh, reading, composing, replies and binary attachments. The interactive clients share a [worker](../corgos/user/apps/src/mail.rs) and [protocol and MIME code](../corgos/net/src/mail.rs). They support manual server settings and presets for mailbox.org, iCloud Mail and eligible Gmail accounts. The iCloud preset requires SMTP STARTTLS.

The [validation record](pawpost_testing.md#reproduce-the-checks) separates local authenticated transfers from the six public endpoint handshakes. Test each preset with an authorized account before claiming provider interoperability. Google OAuth and XOAUTH2, Proton Mail Bridge feasibility, offline search and persistent mail storage remain separate work. Keep consent for Gmail and Drive independent.

## Delivery order and acceptance tests

Run the feasibility checks for iCloud Drive and Proton Mail Bridge independently.

1. **OneDrive copies.** Complete device sign-in, list a paginated folder and transfer files in both directions. Write downloads to a private temporary file on the destination filesystem, verify size and available content checks, then publish without overwriting an existing name. Bind resume state to account, remote object and revision. Test interruption, quota exhaustion, changed remote content, duplicate names, cancellation, expired grants and logout.
2. **Other providers.** Test Dropbox sign-in, folder cursors and resumable uploads. For Google, validate the supported browser handoff and minimum scopes with a test registration first. If only selected files are accessible, label the view accordingly. Test that disconnecting Gmail leaves an independently authorized Drive account usable. Verify each service with its own test account before advertising support.
3. **Decide on background work.** Start sync or offline mail only after explicit copies and manual refresh survive restarts, the user can remove local account state, and conflicts have a documented recovery path. Keep live RAM-only sessions ephemeral. On disk, require an explicit decision to remember an account and a suitable private credential store.

Run the protocol fixtures on the host and the desktop flows in both x86-64 and ARM64 guests. Keep live accounts and service credentials out of automated test images. Check interrupted transfers and a full destination on disposable disks. A passing fixture alone does not establish provider compatibility.
