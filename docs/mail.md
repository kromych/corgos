# PawPost

Choose **PawPost** in Start or run `desktop --pawpost`. On the console, over SSH or in tmux, run `pawpost tui` in a terminal with at least 48 columns and 14 rows. Both clients list up to 50 recent messages. Opening a message leaves its read flag unchanged.

The original `mail` command accepts the same arguments as `pawpost`, including `list`, `read` and `send` for small text messages. The desktop also accepts `--mail`.

![The PawPost window showing a message with the sender, reply address and binary attachment visible](screenshots/mail.png)

## Sign in

Check the clock and network first. Press `Ctrl+P` in the terminal or `F2` on the desktop to cycle through profiles. Use `Tab` to advance and `Ctrl+U` to clear a field. Confirm both host names before entering an app password. Changing a server or identity clears the password.

PawPost signs in to IMAP to list your messages. It signs in to SMTP only when you send, so opening the inbox does not test outgoing mail. Each server receives the same app password over a separate, verified TLS connection.

| Profile | IMAP | SMTP | Credentials |
| --- | --- | --- | --- |
| [mailbox.org](https://kb.mailbox.org/en/private/e-mail/e-mail-configuration/) | `imap.mailbox.org:993` | `smtp.mailbox.org:465`, TLS | Use the primary address and an [email app password](https://kb.mailbox.org/en/private/security-and-privacy/e-mail-password/) enabled for both protocols. |
| [Gmail](https://developers.google.com/workspace/gmail/imap/imap-smtp) | `imap.gmail.com:993` | `smtp.gmail.com:465`, TLS | Use the full address. Only accounts eligible for [Google app passwords](https://support.google.com/accounts/answer/185833) can use this profile. Do not enter your main Google password. |
| [iCloud](https://support.apple.com/en-us/102525) | `imap.mail.me.com:993` | `smtp.mail.me.com:587`, STARTTLS | Use an [app-specific password](https://support.apple.com/en-us/102654). The IMAP login defaults to the part before @ and the SMTP login to the full address. Override the IMAP login if required. |
| Manual | Host or host:port, TLS | Host or host:port, TLS or STARTTLS | Blank login names default to the sender address. Give separate IMAP and SMTP names if required. |

Manual IMAP defaults to port 993. SMTP defaults to 465 with implicit TLS and 587 with required STARTTLS. A failed upgrade ends the connection before authentication. Passwords must be printable ASCII. A server must accept the TLS algorithms in CorgOS and a supported password login. OAuth sign-in and Proton Mail Bridge are unsupported.

## Read and send

Use the Ctrl shortcuts on the local text console. Function keys work on the desktop and in SSH terminals that send them. When PawPost has focus, it handles `F2`, `F3` and `F4` itself. Use `Alt+Tab` to switch desktop windows.

| In | Keyboard action |
| --- | --- |
| Inbox | Up and Down select a message. Page Up and Page Down move a screen at a time. Enter opens. Press r to refresh, c to compose or l to sign out. |
| Message | Scroll with arrows or Page Up and Page Down. Use Tab to select an attachment and s to save. Press r to reply or Esc to return. |
| Compose | Use Tab between To, Subject and Message. Enter starts a new line in the message. |
| Draft attachments | `Ctrl+A` or `F2` attaches a file. `Ctrl+N` or `F4` selects the next file. `Ctrl+R` or `F3` removes the selected file. |
| File selection | Choose a file in the desktop picker or type an absolute path. Press Enter to submit. Choose a new name when saving. |
| Review | Press `Ctrl+S` or `F5` to review the recipient, subject, filenames and byte counts. Reply-To can differ from the sender. Press y to send or n to return to the draft. |
| Waiting | Esc cancels the operation. After a submission with unknown delivery, check with the recipient before resending. There is no automatic retry. |

Only plain text is shown. The clients do not render HTML, fetch remote pictures, open downloads or extract archives. Attachments are excluded from replies unless added explicitly. Unsent drafts, the current message and sign-in state are in memory only. Signing out or leaving the client discards the session.

![Review the recipient, subject and attachment before sending](screenshots/mail-review.png)

## Attachments and limits

Use regular files with simple basenames. Links in the source path are refused. An attachment is checked when selected and verified again before submission. If its bytes changed, remove and reattach it. Only its basename goes into the message.

Save attachments to a new filename in your home directory. If the message or file has changed, reopen the message and select the attachment again. Saving never replaces an existing file. An abrupt shutdown may leave a hidden `.mail-*.part` file.

Interactive mail supports one recipient, 256 KiB of text, eight outgoing attachments, 10 MiB of decoded file data and 16 MiB per encoded message. A server may impose a lower limit. On the desktop the built-in bitmap font can show a question mark for unsupported characters. UTF-8 text remains intact.
