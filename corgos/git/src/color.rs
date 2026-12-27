//! Style display fields as they are formatted. Raw objects, paths in
//! machine-readable formats and transport data bypass terminal styling.

use super::{Error, Result};
use alloc::{borrow::Cow, vec::Vec};
use core::fmt::{self, Display};

#[derive(Clone, Copy, Default)]
pub(crate) struct Colors(bool);

struct Painted<T>(&'static str, T);

impl<T: Display> Display for Painted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return self.1.fmt(f);
        }
        write!(f, "{}{}\x1b[0m", self.0, self.1)
    }
}

impl Colors {
    /// Recognize global and display-command options. Leave pathspecs,
    /// directory names, remote URLs and commit messages alone.
    pub fn parse<'a>(args: &'a [&'a str], auto: bool) -> Result<(Self, Cow<'a, [&'a str]>)> {
        if !args
            .iter()
            .any(|s| s.starts_with("--color") || *s == "--no-color")
        {
            return Ok((Self(auto), Cow::Borrowed(args)));
        }
        let mut enabled = auto;
        let mut argv = Vec::with_capacity(args.len());
        let mut command = None;
        let mut iter = args.iter().copied();
        while let Some(arg) = iter.next() {
            match arg {
                "--color" | "--color=always" => enabled = true,
                "--color=auto" => enabled = auto,
                "--no-color" | "--color=never" => enabled = false,
                _ if arg.starts_with("--color=") => return Err(Error::Invalid("color mode")),
                "-C" if command.is_none() => {
                    argv.push(arg);
                    argv.push(iter.next().ok_or(Error::Invalid("directory"))?);
                }
                "branch" | "remote" | "status" | "diff" | "log" | "show" | "reflog"
                    if command.is_none() =>
                {
                    command = Some(arg);
                    argv.push(arg);
                }
                "-n" if matches!(command, Some("log" | "reflog")) => {
                    argv.push(arg);
                    argv.push(iter.next().ok_or(Error::Invalid("count"))?);
                }
                _ => {
                    argv.push(arg);
                    // Revisions can precede color flags. Branch names and
                    // remote subcommands end option parsing.
                    let done = match command {
                        None => true,
                        Some("branch" | "remote") => !arg.starts_with('-'),
                        Some(_) => false,
                    };
                    if done || arg == "--" {
                        argv.extend(iter);
                        break;
                    }
                }
            }
        }
        Ok((Self(enabled), Cow::Owned(argv)))
    }

    pub fn enabled(self) -> bool {
        self.0
    }

    pub fn when(self, condition: bool) -> Self {
        Self(self.0 && condition)
    }

    fn paint(self, code: &'static str, item: impl Display) -> impl Display {
        Painted(if self.0 { code } else { "" }, item)
    }

    pub fn green(self, item: impl Display) -> impl Display {
        self.paint("\x1b[32m", item)
    }
    pub fn red(self, item: impl Display) -> impl Display {
        self.paint("\x1b[31m", item)
    }
    pub fn yellow(self, item: impl Display) -> impl Display {
        self.paint("\x1b[33m", item)
    }
    pub fn cyan(self, item: impl Display) -> impl Display {
        self.paint("\x1b[36m", item)
    }
    pub fn bold(self, item: impl Display) -> impl Display {
        self.paint("\x1b[1m", item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_options_preserve_operands() {
        for args in [
            &["-C", "--no-color", "status"][..],
            &["diff", "--", "--color=never"],
            &["log", "HEAD", "--", "--no-color"],
            &["commit", "-m", "--no-color"],
            &["remote", "add", "origin", "--no-color"],
        ] {
            let (colors, argv) = Colors::parse(args, true).unwrap();
            assert!(colors.enabled());
            assert_eq!(&*argv, args);
        }
        assert!(Colors::parse(&["diff", "--color=maybe"], false).is_err());
    }
}
