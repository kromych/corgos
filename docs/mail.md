# PawPost

Choose **PawPost** in Start or run `desktop --pawpost`. From a terminal, SSH or tmux run `pawpost tui`. The two interfaces share inbox, compose and file operations. The one-shot `mail list`, `mail read` and `mail send` commands remain available for small text messages.

The original `mail` command accepts all the same arguments as `pawpost`. The desktop also accepts `--mail`.

![The PawPost window reading a fixture message with the sender, reply address and binary attachment visible](screenshots/mail.png)

## Sign in

Check the date and network first. Press F2 to cycle through the profiles. Confirm both host names before entering an app password. The incoming and outgoing servers will each receive that password over a separate, verified TLS connection. Changing an endpoint or identity clears the password. Press Tab to advance and Ctrl-U to clear a field.

| Profile | IMAP | SMTP | Credentials |
| --- | --- | --- | --- |
| [mailbox.org](https://kb.mailbox.org/en/private/e-mail/e-mail-configuration/) | `imap.mailbox.org:993` | `smtp.mailbox.org:465`, TLS | Use the primary address and an [email app password](https://kb.mailbox.org/en/private/security-and-privacy/e-mail-password/) enabled for both protocols. |
| [Gmail](https://developers.google.com/workspace/gmail/imap/imap-smtp) | `imap.gmail.com:993` | `smtp.gmail.com:465`, TLS | Use the full address. Only accounts eligible for [Google app passwords](https://support.google.com/accounts/answer/185833) can use this profile. Do not enter your main Google password. |
| [iCloud](https://support.apple.com/en-us/102525) | `imap.mail.me.com:993` | `smtp.mail.me.com:587`, STARTTLS | Use an [app-specific password](https://support.apple.com/en-us/102654). The IMAP login defaults to the part before @ and the SMTP login to the full address. Override the IMAP login if required. |
| Manual | Host or host:port, TLS | Host or host:port, TLS or STARTTLS | Blank login names default to the sender address. Give separate IMAP and SMTP names if required. |

On 29 December 2026, the host build of the CorgOS TLS client successfully verified the certificates and greetings at all six endpoints above, including the iCloud SMTP upgrade. The check used the host's DNS and TCP sockets. No provider account was used, so sign-in and delivery still need separate verification. Manual IMAP defaults to port 993. SMTP defaults to 465 with implicit TLS and 587 with required STARTTLS. A failed upgrade ends the connection before authentication. Passwords must be printable ASCII. A server must accept the TLS algorithms in CorgOS and a supported password login. OAuth and Proton Mail Bridge are outside this version.

## Read and send

| In | Keyboard action |
| --- | --- |
| Inbox | Up and Down select a message. Page Up and Page Down move a screen at a time. Enter opens. Press r to refresh, c to compose or l to sign out. |
| Message | Scroll with arrows or Page Up and Page Down. Use Tab to select an attachment and s to save. Press r to reply or Esc to return. |
| Compose | Use Tab between To, Subject and Message. Enter starts a new line in the message. F2 attaches a file, F4 changes the selected file and F3 removes it. |
| File selection | Choose a file in the desktop picker or type an absolute path. Press Enter to submit. Choose a new name when saving. |
| Review | F5 opens the review. Check the actual recipient, subject, filenames and byte counts. Reply-To can differ from the sender. Press y to send or n to return to the draft. |
| Waiting | Esc cancels the operation. After a submission with unknown delivery, check with the recipient before resending. There is no automatic retry. |

The inbox shows up to 50 recent messages. Opening one leaves its read flag alone. Only plain text is shown. The clients do not render HTML, fetch remote pictures, open downloads or extract archives. Attachments are excluded from replies unless added explicitly. Unsent drafts, the current message and sign-in state are in memory only. Signing out or leaving the client discards the session.

## Attachments and limits

Use regular files with simple basenames. Links in the source path are refused. An attachment is checked when selected and verified again before submission. If its bytes changed, remove and reattach it. Only its basename goes into the message.

Saving fetches the message again, verifies the mailbox identity, UID, selected filename, length and contents, then publishes a private file without replacing an existing entry. Use your home directory on a filesystem that supports atomic publication. Cancellation cleans up the staged file. An abrupt shutdown may leave a hidden `.mail-*.part` file.

Interactive mail supports one recipient, 256 KiB of text, eight outgoing attachments, 10 MiB of decoded file data and 16 MiB per encoded message. A server may impose a lower limit. Opening or saving currently reads the bounded message in full. On the desktop the built-in bitmap font can show a question mark for unsupported characters. UTF-8 text remains intact.

## Validation

On 29 December 2026, the x86-64 and AArch64 QEMU guests each saved a 10,504-byte binary attachment and sent it back from the terminal. The fixture compared the decoded bytes with the original. Both guests refused to overwrite a file and recovered from rejection, an interrupted SMTP acknowledgement and cancellation. The x86-64 desktop also saved and sent the binary file using a virtual USB keyboard.

![Reviewing the recipient, subject and attachment before sending in the x86-64 guest](screenshots/mail-review.png)

### Reproduce the checks

Run `python3 -Bu tools/test_mail.py` for both disposable guest architectures. The fixture uses a private test CA and a local IMAP and SMTP server. The test submits only to the fixture. It checks incoming binary data, exclusive saving, reply handling, implicit TLS, required STARTTLS, rejection, interrupted acknowledgement and cancellation. The x86-64 test also drives the graphical client with a virtual USB keyboard.

An optional `cargo test -p corgos_net --test mail_interop -- --ignored --nocapture` checks the three public profiles' documented greetings and TLS handshakes. It neither signs in nor sends messages. See the [development plan](mail_031.md) for the wider roadmap.
