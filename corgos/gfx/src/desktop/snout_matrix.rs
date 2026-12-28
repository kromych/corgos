//! The desktop only collects the server and room. Matrix reads the private
//! file, identifies participants and asks for consent on the local console.
use super::*;
use crate::desktop::MatrixAction;
use corgos_abi::input::{KEY_ENTER, KEY_F5, KEY_F6, KEY_TAB};

#[derive(Default)]
pub(super) struct Form {
    server: String,
    room: String,
    editing_room: bool,
    transport_only: bool,
    action: MatrixAction,
}

impl Form {
    pub(super) fn submit_label(&self) -> &'static str {
        match self.action {
            MatrixAction::Join => "Join [Enter]",
            MatrixAction::Wait => "Wait [Enter]",
            MatrixAction::Ring => "Ring [Enter]",
        }
    }

    fn cycle(&mut self) {
        self.action = match self.action {
            MatrixAction::Join => MatrixAction::Wait,
            MatrixAction::Wait => MatrixAction::Ring,
            MatrixAction::Ring => MatrixAction::Join,
        };
    }
}

pub(super) fn button(r: Rect) -> Rect {
    Rect::new(r.x + 364, r.y2() - 56, 104, 26)
}

fn fields(area: Rect) -> [Rect; 2] {
    let w = (area.w - 36).min(456);
    let x = area.x + (area.w - w) / 2;
    let y = area.y + (area.h - 164) / 2;
    [Rect::new(x, y + 58, w, 26), Rect::new(x, y + 110, w, 26)]
}

pub(super) fn area(r: Rect) -> Rect {
    let top = r.y + TITLE_BAR_H + 8;
    Rect::new(r.x + 10, top, r.w - 20, button(r).y - top - 8)
}

impl Snout {
    pub(super) fn enter_matrix(&mut self) {
        self.stop("");
        self.matrix = Some(Form::default());
    }
    pub(super) fn edit_matrix(&mut self, ev: InputEvent, actions: &mut Vec<DesktopAction>) {
        let Some(form) = &mut self.matrix else {
            return;
        };
        self.message.clear();
        match ev.code {
            KEY_F5 => form.cycle(),
            KEY_F6 => form.transport_only = !form.transport_only,
            KEY_TAB => form.editing_room = !form.editing_room,
            KEY_ENTER if form.editing_room => self.submit_matrix(actions),
            KEY_ENTER => form.editing_room = true,
            _ => {
                let c = ev.ascii();
                let room = form.editing_room;
                let field = if room {
                    &mut form.room
                } else {
                    &mut form.server
                };
                if ev.code == KEY_BS {
                    field.pop();
                } else if field.len() < 255
                    && c.is_ascii_graphic()
                    && (room || c.is_ascii_alphanumeric() || b".-:".contains(&c))
                {
                    field.push(char::from(c));
                }
            }
        }
    }
    pub(super) fn matrix_click(
        &mut self,
        r: Rect,
        x: i32,
        y: i32,
        actions: &mut Vec<DesktopAction>,
    ) {
        let (go, back, cycle) = buttons(r);
        if go.contains(x, y) {
            self.submit_matrix(actions);
        } else if back.contains(x, y) {
            self.stop("");
        } else if let Some(form) = &mut self.matrix {
            if cycle.contains(x, y) {
                form.cycle();
                return;
            }
            if button(r).contains(x, y) {
                form.transport_only = !form.transport_only;
                return;
            }
            let [server, room] = fields(area(r));
            if server.contains(x, y) || room.contains(x, y) {
                form.editing_room = room.contains(x, y);
            }
        }
    }
    fn submit_matrix(&mut self, actions: &mut Vec<DesktopAction>) {
        let Some(form) = &mut self.matrix else {
            return;
        };
        if form.server.is_empty() {
            self.message = String::from("Enter the homeserver name with optional port");
            form.editing_room = false;
        } else if !form.room.starts_with('!') || form.room.len() < 2 {
            self.message = String::from("Enter a room ID beginning with !");
            form.editing_room = true;
        } else {
            actions.push(DesktopAction::SnoutMatrix {
                action: form.action,
                protected: !form.transport_only,
                server: core::mem::take(&mut form.server),
                room: core::mem::take(&mut form.room),
            });
            self.stop("");
        }
    }
}

pub(super) fn draw(canvas: &mut Canvas<'_>, area: Rect, pal: &ThemePalette, form: &Form) {
    canvas.fill_rect(area, pal.win_alt);
    let [server, room] = fields(area);
    centered(
        canvas,
        Rect::new(area.x, server.y - 58, area.w, 16),
        match form.action {
            MatrixAction::Join => "Join a call   Camera off   Mic muted",
            MatrixAction::Wait => "Wait for a call   Camera off   Mic muted",
            MatrixAction::Ring => "Ring the other member   Camera off   Mic muted",
        },
        pal.text,
    );
    centered(
        canvas,
        Rect::new(area.x, server.y - 40, area.w, 16),
        if form.transport_only {
            "Media server can access this call"
        } else {
            "Require end-to-end encryption and verified device"
        },
        if form.transport_only {
            pal.red
        } else {
            pal.muted
        },
    );
    for (field, label, placeholder, value, active) in [
        (
            server,
            "Homeserver",
            "matrix.example.org:8448",
            &form.server,
            !form.editing_room,
        ),
        (
            room,
            "Room ID",
            "!room:example.org",
            &form.room,
            form.editing_room,
        ),
    ] {
        canvas.draw_text(field.x, field.y - 19, label, pal.text);
        canvas.fill_rounded_rect(field, 4, pal.win_input);
        if active {
            canvas.stroke_rect(field, pal.accent);
        }
        let len = ((field.w - 24) / 8).max(1) as usize;
        let visible = &value[value.len().saturating_sub(len)..];
        if value.is_empty() {
            canvas.draw_text(field.x + 8, field.y + 5, placeholder, pal.muted);
        } else {
            canvas.draw_text(field.x + 8, field.y + 5, visible, pal.text);
            if active {
                canvas.fill_rect(
                    Rect::new(field.x + 9 + visible.len() as i32 * 8, field.y + 5, 2, 16),
                    pal.accent,
                );
            }
        }
    }
    centered(
        canvas,
        Rect::new(area.x, room.y2() + 10, area.w, 16),
        if form.transport_only {
            "Use a private device token in ~/matrix.token"
        } else {
            "Use the dedicated device in ~/matrix"
        },
        pal.muted,
    );
}
