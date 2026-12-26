//! Sunday-first Gregorian month grids for the text and desktop calendars.
use crate::time::{days_from_civil, days_in_month};

pub const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Blank cells are zero. Month numbers start at one.
pub fn month_grid(year: i32, month: u8) -> Option<[[u8; 7]; 6]> {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let mut grid = [[0; 7]; 6];
    let first = (days_from_civil(year as i64, month as u32, 1) + 4).rem_euclid(7) as usize;
    for day in 1..=days_in_month(year, month) {
        let cell = first + day as usize - 1;
        grid[cell / 7][cell % 7] = day;
    }
    Some(grid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_boundaries() {
        assert_eq!(month_grid(1970, 1).unwrap()[0], [0, 0, 0, 0, 1, 2, 3]);
        assert_eq!(month_grid(2026, 2).unwrap()[3][6], 28);
        assert_eq!(month_grid(2026, 8).unwrap()[5], [30, 31, 0, 0, 0, 0, 0]);
        assert_eq!(month_grid(2000, 2).unwrap()[4][2], 29);
        assert!(month_grid(0, 1).is_none() && month_grid(2026, 13).is_none());
    }

    #[test]
    fn entire_gregorian_cycle_has_contiguous_weekdays() {
        let mut weekday = 4; // Thursday, 1 January 1970
        for year in 1970..2370 {
            for month in 1..=12 {
                let grid = month_grid(year, month).unwrap();
                let mut expected = 1;
                for (i, day) in grid.into_iter().flatten().enumerate() {
                    if day != 0 {
                        assert_eq!((i % 7, day), (weekday, expected));
                        weekday = (weekday + 1) % 7;
                        expected += 1;
                    }
                }
                assert_eq!(expected, 1 + days_in_month(year, month));
            }
        }
        assert_eq!(weekday, 4);
    }
}
