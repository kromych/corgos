use super::*;

impl Mail {
    pub fn field_count(&self) -> usize {
        match self.page {
            Page::Login => FIELDS.len(),
            Page::Compose => COMPOSE.len(),
            Page::Attach | Page::Save => 1,
            _ => 0,
        }
    }

    pub fn field(&self, index: usize) -> &str {
        match (self.page, index) {
            (Page::Login, 0) => &self.account.email,
            (Page::Login, 1) => &self.account.imap,
            (Page::Login, 2) => &self.account.smtp,
            (Page::Login, 3) => &self.account.security,
            (Page::Login, 4) => &self.account.incoming,
            (Page::Login, 5) => &self.account.outgoing,
            (Page::Login, PASSWORD) if !self.account.secret.is_empty() => "********",
            (Page::Compose, 0) => &self.draft.to,
            (Page::Compose, 1) => &self.draft.subject,
            (Page::Compose, BODY) => &self.draft.body,
            (Page::Attach | Page::Save, 0) => &self.path,
            _ => "",
        }
    }

    fn edit_field(&mut self) -> Option<(&mut String, usize)> {
        match (self.page, self.focus) {
            (Page::Login, 0) => Some((&mut self.account.email, 254)),
            (Page::Login, 1) => Some((&mut self.account.imap, 260)),
            (Page::Login, 2) => Some((&mut self.account.smtp, 260)),
            (Page::Login, 3) => Some((&mut self.account.security, 8)),
            (Page::Login, 4) => Some((&mut self.account.incoming, 254)),
            (Page::Login, 5) => Some((&mut self.account.outgoing, 254)),
            (Page::Compose, 0) => Some((&mut self.draft.to, 254)),
            (Page::Compose, 1) => Some((&mut self.draft.subject, SUBJECT_BYTES)),
            (Page::Compose, BODY) => Some((&mut self.draft.body, 256 * 1024)),
            (Page::Attach | Page::Save, 0) => Some((&mut self.path, 1024)),
            _ => None,
        }
    }

    pub fn focus_field(&mut self, index: usize) {
        if self.busy() {
            return;
        }
        self.focus = index.min(self.field_count().saturating_sub(1));
        self.cursor = self.field(self.focus).len();
    }

    fn password_key(&mut self, key: u16, ch: Option<char>) {
        let secret = &mut self.account.secret;
        if key == 21 {
            self.account.forget();
        } else if key == KEY_BS || key == 127 {
            let len = secret.len();
            if len != 0 {
                let start = self
                    .account
                    .password()
                    .char_indices()
                    .next_back()
                    .map_or(0, |(i, _)| i);
                self.account.secret[start..].fill(0);
                self.account.secret.truncate(start);
            }
        } else if let Some(ch) = ch.filter(|c| !c.is_control()) {
            if secret.is_empty() {
                secret.reserve_exact(256);
            }
            if secret.len() + ch.len_utf8() <= 256 {
                secret.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
            } else {
                self.status = "Password too long".into();
            }
        }
        self.cursor = self.field(self.focus).len();
    }

    fn edit(&mut self, key: u16, ch: Option<char>) {
        if self.page == Page::Login && self.focus == PASSWORD {
            self.password_key(key, ch);
            return;
        }
        let body = self.page == Page::Compose && self.focus == BODY;
        let pos = self.cursor;
        let Some((field, limit)) = self.edit_field() else {
            return;
        };
        let previous_len = field.len();
        let mut pos = field.floor_char_boundary(pos.min(previous_len));
        match key {
            KEY_LEFT => pos = field.floor_char_boundary(pos.saturating_sub(1)),
            KEY_RIGHT => pos = field.ceil_char_boundary(pos + 1),
            KEY_HOME => pos = field[..pos].rfind('\n').map_or(0, |i| i + 1),
            KEY_END => pos += field[pos..].find('\n').unwrap_or(field.len() - pos),
            KEY_UP | KEY_DOWN if body => {
                let start = field[..pos].rfind('\n').map_or(0, |i| i + 1);
                let column = field[start..pos].chars().count();
                let next = if key == KEY_UP {
                    if start == 0 {
                        return;
                    }
                    field[..start - 1].rfind('\n').map_or(0, |i| i + 1)
                } else if let Some(end) = field[pos..].find('\n') {
                    pos + end + 1
                } else {
                    return;
                };
                let line = field[next..].split('\n').next().unwrap_or("");
                pos = next
                    + line
                        .char_indices()
                        .nth(column)
                        .map_or(line.len(), |(i, _)| i);
            }
            21 => {
                field.clear();
                pos = 0;
            }
            KEY_BS | 127 if pos > 0 => {
                pos = field.floor_char_boundary(pos - 1);
                field.remove(pos);
            }
            KEY_DELETE if pos < field.len() => {
                field.remove(pos);
            }
            _ => {
                let Some(c) = ch.filter(|c| !c.is_control() || body && *c == '\n') else {
                    return;
                };
                if field.len() + c.len_utf8() > limit {
                    self.status = "Field length limit reached".into();
                    return;
                }
                field.insert(pos, c);
                pos += c.len_utf8();
            }
        }
        let edited = field.len() != previous_len;
        self.cursor = pos;
        if edited && self.page == Page::Login {
            self.account.forget();
            if matches!(self.focus, 1..=3) {
                self.account.profile = Profile::Manual;
            }
        }
    }

    pub fn cycle_part(&mut self, back: bool) {
        if self.busy() {
            return;
        }
        let count = if self.page == Page::Read {
            self.letter.files.len()
        } else {
            self.draft.files.len()
        };
        if count > 0 {
            self.part = (self.part + if back { count - 1 } else { 1 }) % count;
        }
    }

    /// Send a Unicode scalar without interpreting pasted text as a shortcut.
    pub fn type_char(&mut self, ch: char) {
        if !self.busy() && !self.closed {
            self.edit(0, Some(ch));
        }
    }

    /// Special keys use the shared input ABI. Control shortcuts use ASCII
    /// control bytes. Use type_char for non-ASCII input.
    pub fn key(&mut self, key: u16, lines: usize) {
        use Action::*;
        if self.closed {
            return;
        }
        if matches!(key, KEY_ESC | 3) {
            self.act(Back);
            return;
        }
        if self.busy() {
            return;
        }
        let lines = lines.max(1);
        let key = if key == 13 { KEY_ENTER } else { key };
        let ch = if (32..=126).contains(&key) {
            char::from_u32(key as u32)
        } else {
            None
        };
        let body = self.page == Page::Compose && self.focus == BODY;
        match (self.page, key) {
            (Page::Login, KEY_F2) => self.act(NextProfile),
            (Page::Login, KEY_ENTER) if self.focus == PASSWORD => self.act(Login),
            (Page::Login | Page::Compose, KEY_TAB) => {
                self.focus_field((self.focus + 1) % self.field_count())
            }
            (Page::Login | Page::Compose, KEY_ENTER | KEY_DOWN) if !body => {
                self.focus_field(self.focus + 1)
            }
            (Page::Login | Page::Compose, KEY_UP) if !body => {
                self.focus_field(self.focus.saturating_sub(1))
            }
            (Page::Inbox, KEY_ENTER) => self.act(Open),
            (Page::Inbox, KEY_UP | KEY_PGUP) => {
                self.selected = self
                    .selected
                    .saturating_sub(if key == KEY_UP { 1 } else { lines })
            }
            (Page::Inbox, KEY_DOWN | KEY_PGDN) => {
                self.selected = self
                    .selected
                    .saturating_add(if key == KEY_DOWN { 1 } else { lines })
                    .min(self.rows.len().saturating_sub(1))
            }
            (Page::Inbox, KEY_HOME) => self.selected = 0,
            (Page::Inbox, KEY_END) => self.selected = self.rows.len().saturating_sub(1),
            (Page::Inbox, 114 | KEY_F5) => self.act(Refresh),
            (Page::Inbox | Page::Read, 99) => self.act(Compose),
            (Page::Inbox | Page::Read, 108) => self.act(SignOut),
            (Page::Inbox | Page::Read, 113) => self.act(Back),
            (Page::Read, 114) => self.act(Reply),
            (Page::Read, 115) => self.act(Save),
            (Page::Read, KEY_LEFT | KEY_RIGHT | KEY_TAB) => self.cycle_part(key == KEY_LEFT),
            (Page::Read | Page::Confirm, KEY_UP | KEY_PGUP) => {
                self.scroll = self
                    .scroll
                    .saturating_sub(if key == KEY_UP { 1 } else { lines })
            }
            (Page::Read | Page::Confirm, KEY_DOWN | KEY_PGDN) => {
                self.scroll = self
                    .scroll
                    .saturating_add(if key == KEY_DOWN { 1 } else { lines })
            }
            (Page::Read | Page::Confirm, KEY_HOME) => self.scroll = 0,
            (Page::Compose, KEY_F2 | 1) => self.act(Attach),
            (Page::Compose, KEY_F3 | 18) => self.act(Remove),
            (Page::Compose, KEY_F4 | 14) => self.cycle_part(false),
            (Page::Compose, KEY_F5 | 19) => self.act(Review),
            (Page::Compose, KEY_ENTER) => self.edit(0, Some('\n')),
            (Page::Attach | Page::Save, KEY_ENTER) => self.act(SubmitPath),
            (Page::Confirm, 121) => self.act(Send),
            (Page::Discard, 121) => self.act(Discard),
            (Page::Confirm | Page::Discard, 110) => self.act(Back),
            _ => self.edit(key, ch),
        }
    }
}
