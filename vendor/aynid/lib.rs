// SPDX-License-Identifier: GPL-2.0-or-later
#![no_std]
#![allow(warnings)]
#![allow(clashing_extern_declarations)]

extern crate alloc;

mod am_map;
pub mod art;
pub mod corgos_platform;
mod d_event;
mod d_items;
mod d_iwad;
mod d_loop;
mod d_main;
mod d_mode;
pub mod doomgeneric;
mod dstrings;
mod english;
mod f_finale;
mod f_wipe;
mod g_game;
mod game;
mod hu_lib;
mod hu_stuff;
mod i_joystick;
mod i_scale;
mod i_sound;
mod i_system;
mod i_timer;
pub mod i_video;
mod info;
mod m_argv;
mod m_bbox;
mod m_cheat;
mod m_config;
mod m_controls;
mod m_fixed;
mod m_menu;
mod m_misc;
mod m_random;
mod memio;
mod p_ceilng;
mod p_enemy;
mod p_floor;
mod p_inter;
mod p_lights;
mod p_map;
mod p_maputl;
mod p_mobj;
mod p_pspr;
mod p_saveg;
mod p_setup;
mod p_sight;
mod p_spec;
mod p_switch;
mod p_tick;
mod r_bsp;
mod r_data;
mod r_draw;
mod r_main;
mod r_plane;
mod r_segs;
mod r_sky;
mod r_things;
mod s_sound;
mod sha1;
mod sounds;
mod st_lib;
mod st_stuff;
mod statdump;
mod tables;
mod v_video;
mod w_checksum;
mod w_file;
mod w_wad;
mod wi_stuff;
mod z_zone;

#[cfg(feature = "desktop")]
pub mod desktop;
#[cfg(not(feature = "desktop"))]
#[path = "headless/silent.rs"]
mod silent;
