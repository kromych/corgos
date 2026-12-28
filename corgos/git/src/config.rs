//! Direct repository settings. Preserve unrelated sections verbatim and
//! never follow includes or import configuration from a clone source.
use super::{advertise, commit, network, refs, text, Error, Fs, Head, Repository, Result};
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

const LIMIT: usize = 64 * 1024;
const BAD: Error = Error::Unsupported("repository configuration");

fn remote_name(name: &str) -> Result<()> {
    refs::valid(name)?;
    if name.contains('/')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Error::Invalid("remote name"));
    }
    Ok(())
}

fn value(s: &str) -> Result<&str> {
    if s.is_empty()
        || s.trim() != s
        || s.chars().any(char::is_control)
        || s.contains(['"', '\\', ';', '#'])
    {
        return Err(BAD);
    }
    Ok(s)
}

fn address(url: &str) -> Result<&str> {
    value(url)?;
    if url.starts_with("https://") {
        advertise::discovery_url(url)?;
    } else if network::network_url(url) {
        network::ssh_target(url)?;
    } else if url.starts_with('-') {
        return Err(Error::Invalid("repository path"));
    }
    Ok(url)
}

fn parse_value(raw: &str) -> Result<&str> {
    let raw = raw.trim();
    value(
        raw.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw),
    )
}

fn get(raw: &str, section: &str, key: &str) -> Result<Option<String>> {
    let mut inside = false;
    let mut found = None;
    for line in raw.lines().map(str::trim) {
        if line.starts_with('[') {
            inside =
                line == section || (!section.contains('"') && line.eq_ignore_ascii_case(section));
        } else if inside {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    if found.is_some() {
                        return Err(BAD);
                    }
                    found = Some(String::from(parse_value(v)?));
                }
            }
        }
    }
    Ok(found)
}

impl<F: Fs> Repository<'_, F> {
    pub(crate) fn config(&self) -> Result<String> {
        let raw = self.read("config", LIMIT)?;
        Ok(text(&raw)?.into())
    }

    pub(crate) fn update_config(&self, old: &str, new: &str) -> Result<()> {
        if new.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        self.configured_bare()?;
        if old.lines().any(|s| s.ends_with('\\')) {
            return Err(BAD);
        }
        self.publish_if("config", new.as_bytes(), |_| {
            if self.config()? != old {
                return Err(Error::Invalid("config changed"));
            }
            Ok(())
        })
    }

    pub(crate) fn user(&self) -> Result<String> {
        let raw = self.config()?;
        let field = |k| {
            get(&raw, "[user]", k)?.ok_or(Error::Invalid(
                "set user.name and user.email with corgit config or pass --author",
            ))
        };
        let user = format!("{} <{}>", field("name")?, field("email")?);
        commit::validate_metadata(&user, "identity")?;
        Ok(user)
    }

    pub(crate) fn config_user(
        &self,
        key: &str,
        new: Option<&str>,
        out: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let key = match key {
            "user.name" => "name",
            "user.email" => "email",
            _ => return Err(Error::Invalid("config key (user.name or user.email)")),
        };
        let old = self.config()?;
        let current = get(&old, "[user]", key)?;
        let Some(new) = new else {
            return out(format!("{}\n", current.ok_or(Error::NotFound)?).as_bytes());
        };
        value(new)?;
        if new.contains(['<', '>'])
            || (key == "email" && (!new.contains('@') || new.chars().any(char::is_whitespace)))
        {
            return Err(Error::Invalid("identity"));
        }
        let mut inside = false;
        let mut next = String::new();
        for line in old.split_inclusive('\n') {
            let s = line.trim();
            if s.starts_with('[') {
                inside = s.eq_ignore_ascii_case("[user]");
            }
            if inside
                && s.split_once('=')
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(key))
            {
                continue;
            }
            next.push_str(line);
        }
        next.push_str(&format!("\n[user]\n\t{key} = {new}\n"));
        self.update_config(&old, &next)
    }

    /// Only this exact filter promises that missing tree leaves are blobs.
    /// Never follow remote aliases, includes, redirects or SSH URLs here.
    pub(crate) fn promisor_url(&self) -> Result<Option<String>> {
        let Some(bytes) = self.optional("config", LIMIT)? else {
            return Ok(None);
        };
        let raw = text(&bytes)?;
        let origin = "[remote \"origin\"]";
        if get(raw, origin, "promisor")?.as_deref() != Some("true")
            || get(raw, origin, "partialclonefilter")?.as_deref() != Some("blob:none")
        {
            return Ok(None);
        }
        self.configured_bare()?;
        let url = get(raw, origin, "url")?.ok_or(BAD)?;
        advertise::discovery_url(&url)?;
        Ok(Some(url))
    }

    pub(crate) fn remote_url(&self, name: &str) -> Result<Option<String>> {
        remote_name(name)?;
        let raw = self.config()?;
        let url = get(&raw, &format!("[remote \"{name}\"]"), "url")?;
        if let Some(s) = &url {
            address(s)?;
        }
        Ok(url)
    }

    pub(crate) fn remotes(
        &self,
        args: &[&str],
        colors: crate::Colors,
        out: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        match args {
            ["add", name, url] => self.add_remote(name, url, None),
            ["get-url", name] => {
                out(format!("{}\n", self.remote_url(name)?.ok_or(Error::NotFound)?).as_bytes())
            }
            [] | ["-v" | "--verbose"] => {
                #[derive(Default)]
                struct Urls<'a> {
                    urls: Vec<&'a str>,
                    push: Vec<&'a str>,
                }
                // Read one config snapshot. Listing a push override never
                // authorizes using it for a transfer.
                let raw = self.config()?;
                let mut remotes = BTreeMap::<_, Urls>::new();
                let mut current = None;
                for line in raw.lines().map(str::trim) {
                    if line.starts_with('[') {
                        current = None;
                        if let Some(name) = line
                            .strip_prefix("[remote \"")
                            .and_then(|s| s.strip_suffix("\"]"))
                        {
                            remote_name(name)?;
                            current = Some(remotes.entry(name).or_default());
                        }
                    } else if !args.is_empty() {
                        if let (Some(remote), Some((key, raw))) =
                            (&mut current, line.split_once('='))
                        {
                            if key.trim().eq_ignore_ascii_case("url") {
                                remote.urls.push(address(parse_value(raw)?)?);
                            } else if key.trim().eq_ignore_ascii_case("pushurl") {
                                remote.push.push(address(parse_value(raw)?)?);
                            }
                        }
                    }
                }
                for (name, remote) in remotes {
                    let name = colors.cyan(name);
                    if args.is_empty() {
                        out(format!("{name}\n").as_bytes())?;
                        continue;
                    }
                    if let Some(url) = remote.urls.first() {
                        out(format!("{name}\t{url} (fetch)\n").as_bytes())?;
                    } else {
                        out(format!("{name}\t\n").as_bytes())?;
                    }
                    let push = if remote.push.is_empty() {
                        remote.urls
                    } else {
                        remote.push
                    };
                    for url in push {
                        out(format!("{name}\t{url} (push)\n").as_bytes())?;
                    }
                }
                Ok(())
            }
            _ => Err(Error::Invalid("remote arguments")),
        }
    }

    fn add_remote(&self, name: &str, url: &str, branch: Option<&str>) -> Result<()> {
        remote_name(name)?;
        address(url)?;
        let old = self.config()?;
        let section = format!("[remote \"{name}\"]");
        if old.lines().any(|s| s.trim() == section) {
            return Err(Error::Exists);
        }
        let mut next = format!(
            "{}\n{section}\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/{name}/*\n",
            old
        );
        if let Some(branch) = branch {
            refs::valid(branch)?;
            value(branch)?;
            next.push_str(&format!(
                "[branch \"{branch}\"]\n\tremote = {name}\n\tmerge = refs/heads/{branch}\n"
            ));
        }
        self.update_config(&old, &next)
    }

    pub(crate) fn remember_source(&self, source: &Self, head: &Head) -> Result<()> {
        let path = source.dir.strip_suffix("/.git").unwrap_or(&source.dir);
        if let Some(path) = self.fs.absolute(path)? {
            self.set_origin(&path, head)?;
        }
        Ok(())
    }

    pub(crate) fn set_origin(&self, url: &str, head: &Head) -> Result<()> {
        let branch = match head {
            Head::Branch(name) => Some(name.as_str()),
            Head::Detached(_) => None,
        };
        self.add_remote("origin", url, branch)?;
        // HEAD is deliberately absent until the entire clone succeeds.
        let refs = self.refs()?;
        let tip = match head {
            Head::Branch(name) => refs.get(&format!("refs/heads/{name}")).copied(),
            Head::Detached(id) => Some(*id),
        };
        if let Some(tip) = tip {
            let who = self.identity("Corgit <corgit@localhost>")?;
            let line = format!("{} {tip} {who}\tclone: from origin\n", super::Oid([0; 20]));
            self.publish("logs/HEAD", line.as_bytes())?;
            if let Some(name) = branch {
                self.publish(&format!("logs/refs/heads/{name}"), line.as_bytes())?;
            }
        }
        for (name, id) in refs {
            if let Some(name) = name.strip_prefix("refs/heads/") {
                self.publish(
                    &format!("refs/remotes/origin/{name}"),
                    format!("{id}\n").as_bytes(),
                )?;
            }
        }
        Ok(())
    }

    pub(crate) fn upstream(&self) -> Result<(String, String)> {
        let Head::Branch(branch) = self.head()? else {
            return Err(Error::Unsupported("detached HEAD"));
        };
        let section = format!("[branch \"{branch}\"]");
        let raw = self.config()?;
        let remote = get(&raw, &section, "remote")?.ok_or(Error::Invalid("no upstream remote"))?;
        remote_name(&remote)?;
        let merge = get(&raw, &section, "merge")?.ok_or(Error::Invalid("no upstream branch"))?;
        let target = merge.strip_prefix("refs/heads/").ok_or(BAD)?;
        refs::valid(target)?;
        Ok((remote, target.into()))
    }

    pub(crate) fn validate_push(&self, remote: &str) -> Result<()> {
        let raw = self.config()?;
        let section = format!("[remote \"{remote}\"]");
        for key in ["pushurl", "push", "mirror"] {
            if get(&raw, &section, key)?.is_some() {
                return Err(Error::Unsupported("remote push overrides"));
            }
        }
        Ok(())
    }

    pub(crate) fn with_upstream(
        &self,
        remote: &str,
        branch: &str,
        push: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        remote_name(remote)?;
        refs::valid(branch)?;
        value(branch)?;
        let old = self.config()?;
        let section = format!("[branch \"{branch}\"]");
        if get(&old, &section, "remote")?.is_some() || get(&old, &section, "merge")?.is_some() {
            if get(&old, &section, "remote")?.as_deref() == Some(remote)
                && get(&old, &section, "merge")? == Some(format!("refs/heads/{branch}"))
            {
                return push();
            }
            return Err(Error::Exists);
        }
        let next =
            format!("{old}\n{section}\n\tremote = {remote}\n\tmerge = refs/heads/{branch}\n");
        // Reserve the config and validate its old bytes before a remote
        // can accept this push. A failed push leaves the config untouched.
        if next.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        self.configured_bare()?;
        if old.lines().any(|s| s.ends_with('\\')) {
            return Err(BAD);
        }
        self.publish_using(
            "config",
            next.as_bytes(),
            |_| {
                if self.config()? != old {
                    return Err(Error::Invalid("config changed"));
                }
                push()
            },
            |lock, path| self.fs.rename(lock, path).map_err(|_| Error::IoAfterPush),
        )
    }
}
