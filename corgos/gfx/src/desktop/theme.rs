//! Color themes for the CorgOS Wayland desktop shell (`#![forbid(unsafe_code)]`).
//!
//! Includes four dark themes (`Slate`, `Amber`, `Nord`, `Forest`) and one
//! high-contrast daylight light theme (`Paper`).

#![forbid(unsafe_code)]

use crate::blit::{rgb, rgba};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeId {
    #[default]
    Slate,
    Amber,
    Nord,
    Forest,
    Paper,
}

pub const ALL_THEMES: &[ThemeId] = &[
    ThemeId::Slate,
    ThemeId::Amber,
    ThemeId::Nord,
    ThemeId::Forest,
    ThemeId::Paper,
];

impl ThemeId {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Slate => "slate",
            Self::Amber => "amber",
            Self::Nord => "nord",
            Self::Forest => "forest",
            Self::Paper => "paper",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Slate => "Slate",
            Self::Amber => "Amber",
            Self::Nord => "Nord",
            Self::Forest => "Forest",
            Self::Paper => "Paper",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        let t = s.trim();
        if t.eq_ignore_ascii_case("slate") || t.eq_ignore_ascii_case("default") {
            Some(Self::Slate)
        } else if t.eq_ignore_ascii_case("amber") || t.eq_ignore_ascii_case("retro") {
            Some(Self::Amber)
        } else if t.eq_ignore_ascii_case("nord") || t.eq_ignore_ascii_case("frost") {
            Some(Self::Nord)
        } else if t.eq_ignore_ascii_case("forest") || t.eq_ignore_ascii_case("emerald") {
            Some(Self::Forest)
        } else if t.eq_ignore_ascii_case("paper") || t.eq_ignore_ascii_case("light") {
            Some(Self::Paper)
        } else {
            None
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Slate => Self::Amber,
            Self::Amber => Self::Nord,
            Self::Nord => Self::Forest,
            Self::Forest => Self::Paper,
            Self::Paper => Self::Slate,
        }
    }

    pub const fn palette(self) -> &'static ThemePalette {
        match self {
            Self::Slate => &PALETTE_SLATE,
            Self::Amber => &PALETTE_AMBER,
            Self::Nord => &PALETTE_NORD,
            Self::Forest => &PALETTE_FOREST,
            Self::Paper => &PALETTE_PAPER,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub wall_top: u32,
    pub wall_bottom: u32,
    pub wall_grid: u32,
    pub wall_wm_alpha: u8,
    pub bar_bg: u32,
    pub bar_border: u32,
    pub accent: u32,
    pub accent_dark: u32,
    pub accent_text: u32,
    pub win_bg: u32,
    pub win_alt: u32,
    pub win_row_alt: u32,
    pub win_sidebar: u32,
    pub win_input: u32,
    pub win_term_bg: u32,
    pub win_border: u32,
    pub win_focus_border: u32,
    pub title_active: u32,
    pub title_inactive: u32,
    pub pill_focus: u32,
    pub pill_closed: u32,
    pub btn_bg: u32,
    pub btn_border: u32,
    pub badge_bg: u32,
    pub clip_bg: u32,
    pub close_bg: u32,
    pub close_fg: u32,
    pub menu_bg: u32,
    pub text: u32,
    pub muted: u32,
    pub green: u32,
    pub amber: u32,
    pub red: u32,
    pub cyan: u32,
    pub shadow: u32,
    pub icon_folder_inner: u32,
    pub icon_exec_bg: u32,
    pub icon_file_bg: u32,
    pub corgi_muzzle: u32,
}

pub const PALETTE_SLATE: ThemePalette = ThemePalette {
    wall_top: rgb(0x0D, 0x15, 0x22),
    wall_bottom: rgb(0x16, 0x24, 0x36),
    wall_grid: rgba(0x3B, 0x5B, 0x82, 0x24),
    wall_wm_alpha: 0xB0,
    bar_bg: rgb(0x10, 0x18, 0x24),
    bar_border: rgb(0x2A, 0x3D, 0x56),
    accent: rgb(0x3B, 0x9C, 0xF5),
    accent_dark: rgb(0x1C, 0x4A, 0x7A),
    accent_text: rgb(0xF5, 0xFA, 0xFF),
    win_bg: rgb(0x14, 0x1E, 0x2C),
    win_alt: rgb(0x19, 0x26, 0x38),
    win_row_alt: rgb(0x16, 0x21, 0x31),
    win_sidebar: rgb(0x11, 0x1A, 0x26),
    win_input: rgb(0x0D, 0x15, 0x20),
    win_term_bg: rgb(0x0B, 0x11, 0x1A),
    win_border: rgb(0x33, 0x49, 0x66),
    win_focus_border: rgb(0x4F, 0xA8, 0xFF),
    title_active: rgb(0x1D, 0x31, 0x4B),
    title_inactive: rgb(0x17, 0x22, 0x32),
    pill_focus: rgb(0x28, 0x45, 0x6B),
    pill_closed: rgb(0x15, 0x20, 0x30),
    btn_bg: rgb(0x21, 0x31, 0x46),
    btn_border: rgb(0x39, 0x52, 0x70),
    badge_bg: rgb(0x1C, 0x2B, 0x3F),
    clip_bg: rgb(0x2E, 0x26, 0x16),
    close_bg: rgb(0x47, 0x20, 0x28),
    close_fg: rgb(0xFA, 0xF0, 0xF0),
    menu_bg: rgb(0x13, 0x1E, 0x2E),
    text: rgb(0xE8, 0xF0, 0xFA),
    muted: rgb(0x90, 0xA7, 0xC2),
    green: rgb(0x3F, 0xD6, 0x7F),
    amber: rgb(0xF6, 0xB9, 0x4A),
    red: rgb(0xF2, 0x5C, 0x66),
    cyan: rgb(0x4C, 0xD8, 0xEA),
    shadow: rgba(0x03, 0x06, 0x0C, 0x90),
    icon_folder_inner: rgb(0xD4, 0x92, 0x2A),
    icon_exec_bg: rgb(0x16, 0x3D, 0x2A),
    icon_file_bg: rgb(0x22, 0x36, 0x4E),
    corgi_muzzle: rgb(0xE8, 0xEE, 0xF5),
};

pub const PALETTE_AMBER: ThemePalette = ThemePalette {
    wall_top: rgb(0x14, 0x0E, 0x08),
    wall_bottom: rgb(0x26, 0x1A, 0x0E),
    wall_grid: rgba(0xB8, 0x78, 0x28, 0x22),
    wall_wm_alpha: 0xA8,
    bar_bg: rgb(0x17, 0x11, 0x0A),
    bar_border: rgb(0x52, 0x39, 0x1C),
    accent: rgb(0xF5, 0xA6, 0x23),
    accent_dark: rgb(0x63, 0x3E, 0x10),
    accent_text: rgb(0xFF, 0xFA, 0xEE),
    win_bg: rgb(0x1C, 0x15, 0x0D),
    win_alt: rgb(0x26, 0x1C, 0x11),
    win_row_alt: rgb(0x21, 0x18, 0x0F),
    win_sidebar: rgb(0x17, 0x11, 0x0B),
    win_input: rgb(0x12, 0x0D, 0x07),
    win_term_bg: rgb(0x0E, 0x0A, 0x05),
    win_border: rgb(0x5B, 0x41, 0x22),
    win_focus_border: rgb(0xFF, 0xB8, 0x3D),
    title_active: rgb(0x3B, 0x28, 0x13),
    title_inactive: rgb(0x24, 0x1B, 0x11),
    pill_focus: rgb(0x54, 0x38, 0x15),
    pill_closed: rgb(0x1E, 0x16, 0x0E),
    btn_bg: rgb(0x33, 0x25, 0x16),
    btn_border: rgb(0x68, 0x4B, 0x28),
    badge_bg: rgb(0x30, 0x22, 0x13),
    clip_bg: rgb(0x47, 0x32, 0x12),
    close_bg: rgb(0x54, 0x20, 0x1C),
    close_fg: rgb(0xFF, 0xF2, 0xE6),
    menu_bg: rgb(0x1E, 0x16, 0x0E),
    text: rgb(0xFA, 0xEC, 0xD2),
    muted: rgb(0xB8, 0x9B, 0x72),
    green: rgb(0x7E, 0xD9, 0x57),
    amber: rgb(0xFF, 0xC4, 0x4D),
    red: rgb(0xF5, 0x62, 0x52),
    cyan: rgb(0xF2, 0xB6, 0x52),
    shadow: rgba(0x08, 0x04, 0x01, 0x96),
    icon_folder_inner: rgb(0xCC, 0x84, 0x1E),
    icon_exec_bg: rgb(0x29, 0x3D, 0x1A),
    icon_file_bg: rgb(0x3E, 0x2D, 0x19),
    corgi_muzzle: rgb(0xFA, 0xEC, 0xD2),
};

pub const PALETTE_NORD: ThemePalette = ThemePalette {
    wall_top: rgb(0x1D, 0x22, 0x2C),
    wall_bottom: rgb(0x2B, 0x32, 0x40),
    wall_grid: rgba(0x88, 0xC0, 0xD0, 0x20),
    wall_wm_alpha: 0xA8,
    bar_bg: rgb(0x23, 0x28, 0x34),
    bar_border: rgb(0x43, 0x4C, 0x5E),
    accent: rgb(0x88, 0xC0, 0xD0),
    accent_dark: rgb(0x3B, 0x56, 0x6E),
    accent_text: rgb(0xEC, 0xEF, 0xF4),
    win_bg: rgb(0x27, 0x2D, 0x3A),
    win_alt: rgb(0x2E, 0x34, 0x40),
    win_row_alt: rgb(0x2B, 0x31, 0x3E),
    win_sidebar: rgb(0x22, 0x27, 0x33),
    win_input: rgb(0x1E, 0x23, 0x2D),
    win_term_bg: rgb(0x1A, 0x1F, 0x28),
    win_border: rgb(0x4C, 0x56, 0x6A),
    win_focus_border: rgb(0x88, 0xC0, 0xD0),
    title_active: rgb(0x37, 0x42, 0x54),
    title_inactive: rgb(0x2B, 0x31, 0x3E),
    pill_focus: rgb(0x3E, 0x52, 0x68),
    pill_closed: rgb(0x26, 0x2C, 0x38),
    btn_bg: rgb(0x36, 0x3E, 0x4E),
    btn_border: rgb(0x52, 0x5E, 0x74),
    badge_bg: rgb(0x32, 0x3A, 0x4A),
    clip_bg: rgb(0x44, 0x3C, 0x2A),
    close_bg: rgb(0x56, 0x2C, 0x32),
    close_fg: rgb(0xEC, 0xEF, 0xF4),
    menu_bg: rgb(0x25, 0x2B, 0x37),
    text: rgb(0xEC, 0xEF, 0xF4),
    muted: rgb(0xA4, 0xB0, 0xC4),
    green: rgb(0xA3, 0xBE, 0x8C),
    amber: rgb(0xEB, 0xCB, 0x8B),
    red: rgb(0xBF, 0x61, 0x6A),
    cyan: rgb(0x88, 0xC0, 0xD0),
    shadow: rgba(0x0A, 0x0D, 0x12, 0x88),
    icon_folder_inner: rgb(0xC8, 0xA8, 0x66),
    icon_exec_bg: rgb(0x2E, 0x42, 0x34),
    icon_file_bg: rgb(0x37, 0x44, 0x56),
    corgi_muzzle: rgb(0xEC, 0xEF, 0xF4),
};

pub const PALETTE_FOREST: ThemePalette = ThemePalette {
    wall_top: rgb(0x09, 0x17, 0x12),
    wall_bottom: rgb(0x13, 0x2A, 0x21),
    wall_grid: rgba(0x34, 0xD3, 0x99, 0x20),
    wall_wm_alpha: 0xA8,
    bar_bg: rgb(0x0B, 0x19, 0x14),
    bar_border: rgb(0x23, 0x4A, 0x3A),
    accent: rgb(0x34, 0xD3, 0x99),
    accent_dark: rgb(0x15, 0x54, 0x3E),
    accent_text: rgb(0xF0, 0xFD, 0xF7),
    win_bg: rgb(0x0F, 0x20, 0x19),
    win_alt: rgb(0x15, 0x2B, 0x22),
    win_row_alt: rgb(0x12, 0x25, 0x1D),
    win_sidebar: rgb(0x0C, 0x1A, 0x14),
    win_input: rgb(0x09, 0x14, 0x0F),
    win_term_bg: rgb(0x07, 0x10, 0x0C),
    win_border: rgb(0x29, 0x54, 0x42),
    win_focus_border: rgb(0x4A, 0xE3, 0xAA),
    title_active: rgb(0x17, 0x3B, 0x2D),
    title_inactive: rgb(0x12, 0x24, 0x1C),
    pill_focus: rgb(0x1A, 0x4C, 0x3A),
    pill_closed: rgb(0x0F, 0x1F, 0x18),
    btn_bg: rgb(0x19, 0x34, 0x29),
    btn_border: rgb(0x2E, 0x5E, 0x4A),
    badge_bg: rgb(0x16, 0x30, 0x26),
    clip_bg: rgb(0x33, 0x2C, 0x14),
    close_bg: rgb(0x4A, 0x1E, 0x26),
    close_fg: rgb(0xF5, 0xFA, 0xF7),
    menu_bg: rgb(0x0E, 0x1F, 0x18),
    text: rgb(0xE6, 0xF7, 0xEF),
    muted: rgb(0x88, 0xB8, 0xA2),
    green: rgb(0x4A, 0xE3, 0x9C),
    amber: rgb(0xF5, 0xC3, 0x4A),
    red: rgb(0xF2, 0x63, 0x74),
    cyan: rgb(0x4A, 0xD8, 0xD0),
    shadow: rgba(0x02, 0x08, 0x05, 0x94),
    icon_folder_inner: rgb(0xCF, 0x9B, 0x2A),
    icon_exec_bg: rgb(0x14, 0x46, 0x31),
    icon_file_bg: rgb(0x1C, 0x3A, 0x31),
    corgi_muzzle: rgb(0xE6, 0xF7, 0xEF),
};

pub const PALETTE_PAPER: ThemePalette = ThemePalette {
    wall_top: rgb(0xDA, 0xE4, 0xF0),
    wall_bottom: rgb(0xC2, 0xD2, 0xE4),
    wall_grid: rgba(0x2B, 0x4C, 0x72, 0x1E),
    wall_wm_alpha: 0x78,
    bar_bg: rgb(0xEB, 0xF1, 0xF7),
    bar_border: rgb(0xA6, 0xB8, 0xCC),
    accent: rgb(0x1D, 0x63, 0xD6),
    accent_dark: rgb(0xC8, 0xDE, 0xFA),
    accent_text: rgb(0x0E, 0x23, 0x42),
    win_bg: rgb(0xF7, 0xFA, 0xFD),
    win_alt: rgb(0xE8, 0xEF, 0xF7),
    win_row_alt: rgb(0xEE, 0xF4, 0xFA),
    win_sidebar: rgb(0xE3, 0xEC, 0xF5),
    win_input: rgb(0xFF, 0xFF, 0xFF),
    win_term_bg: rgb(0xF0, 0xF5, 0xFA),
    win_border: rgb(0x9E, 0xB2, 0xC8),
    win_focus_border: rgb(0x1D, 0x63, 0xD6),
    title_active: rgb(0xD2, 0xE3, 0xF8),
    title_inactive: rgb(0xE4, 0xEB, 0xF3),
    pill_focus: rgb(0xC5, 0xDC, 0xF8),
    pill_closed: rgb(0xE3, 0xEA, 0xF2),
    btn_bg: rgb(0xDD, 0xE6, 0xF1),
    btn_border: rgb(0x96, 0xAB, 0xC2),
    badge_bg: rgb(0xDC, 0xE7, 0xF4),
    clip_bg: rgb(0xFA, 0xEE, 0xCC),
    close_bg: rgb(0xF4, 0xCF, 0xD2),
    close_fg: rgb(0x8F, 0x19, 0x22),
    menu_bg: rgb(0xF4, 0xF8, 0xFC),
    text: rgb(0x14, 0x20, 0x30),
    muted: rgb(0x52, 0x67, 0x80),
    green: rgb(0x12, 0x7A, 0x42),
    amber: rgb(0xA6, 0x64, 0x08),
    red: rgb(0xC4, 0x25, 0x30),
    cyan: rgb(0x0E, 0x6B, 0x8A),
    shadow: rgba(0x10, 0x20, 0x36, 0x40),
    icon_folder_inner: rgb(0xD9, 0x9B, 0x26),
    icon_exec_bg: rgb(0xCF, 0xEE, 0xDC),
    icon_file_bg: rgb(0xD5, 0xE6, 0xF6),
    corgi_muzzle: rgb(0xFF, 0xFF, 0xFF),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_theme_cycle_and_parse() {
        let mut t = ThemeId::Slate;
        for expected in [
            ThemeId::Amber,
            ThemeId::Nord,
            ThemeId::Forest,
            ThemeId::Paper,
            ThemeId::Slate,
        ] {
            t = t.next();
            assert_eq!(t, expected);
            assert_eq!(ThemeId::from_name(t.slug()), Some(t));
            assert_eq!(ThemeId::from_name(t.label()), Some(t));
        }
        assert_eq!(ThemeId::from_name("light"), Some(ThemeId::Paper));
        assert_eq!(ThemeId::from_name("unknown"), None);
    }
}
