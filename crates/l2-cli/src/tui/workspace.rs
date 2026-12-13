//! Explicit local snapshots and anonymized statistics, never automatic writes

use super::{
    Fleet, Session,
    controls::{Preferences, Prompt},
    packet::Review,
    rate,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Digest;
use std::{
    error::Error,
    io::{Read, Write},
    path::Path,
};

const MAX_BYTES: u64 = 8 * 1024 * 1024;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Workspace<R> {
    version: u8,
    selected: usize,
    prefs: Preferences,
    sessions: Vec<([u8; 32], R)>,
}

fn fingerprint(session: &Session) -> [u8; 32] {
    session.state.digest.clone().finalize().into()
}

pub(super) fn apply(fleet: &mut Fleet, kind: Prompt, path: &Path) -> Result<&'static str> {
    if matches!(kind, Prompt::Export | Prompt::Html) {
        return export(fleet, path, kind);
    }
    if fleet
        .sessions
        .iter()
        .any(|s| s.state.live || s.state.source_gap.is_none())
    {
        return Ok("Workspaces require finished offline files");
    }
    if matches!(kind, Prompt::Save) {
        let workspace = Workspace {
            version: 1,
            selected: fleet.selected,
            prefs: fleet.ui.prefs,
            sessions: fleet
                .sessions
                .iter()
                .map(|s| (fingerprint(s), &s.review))
                .collect(),
        };
        write_new(path, &workspace)?;
        return Ok("Saved workspace · includes notes and labels");
    }
    load(fleet, path)
}

fn export(fleet: &Fleet, path: &Path, kind: Prompt) -> Result<&'static str> {
    let session = fleet.sessions.get(fleet.selected).ok_or("no session")?;
    let state = &session.state;
    let Some(row) = state.rows.get(state.selected) else {
        return Ok("Select a protocol on g first");
    };
    let data = json!({
        "protocol":row.name,
        "frames":row.frames,
        "review":row.issues,
        "invalid":row.invalid,
        "truncated":row.truncated,
        "unresolved":row.unresolved,
        "processing_fps":rate(row.frames,state.elapsed),
        "session_status":format!("{:?}",state.outcome()),
        "source_gap":state.source_gap,
    });
    if matches!(kind, Prompt::Html) {
        use std::fmt::Write as _;
        // Both formats use the same allowlisted scalars and exclude editable annotations
        let mut html = String::from(
            "<!doctype html><html lang=en><meta charset=utf-8><title>Protocol statistics</title><table><caption>Masked protocol statistics</caption>",
        );
        for (key, value) in data.as_object().ok_or("missing statistics")? {
            let text = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            let escaped = text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            write!(html, "<tr><th scope=row>{key}</th><td>{escaped}</td></tr>")?;
        }
        html.push_str("</table></html>");
        publish(path, html.as_bytes())?;
    } else {
        write_new(path, &data)?;
    }
    Ok("Exported selected protocol statistics")
}

fn load(fleet: &mut Fleet, path: &Path) -> Result<&'static str> {
    let mut bytes = Vec::new();
    crate::input::regular(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Ok("Workspace exceeds size limit");
    }
    let workspace: Workspace<Review> = serde_json::from_slice(&bytes)?;
    // Validate the entire snapshot before changing any session
    if workspace.prefs.extra_rows > super::controls::MAX_EXTRA_ROWS
        || workspace.version != 1
        || workspace.selected >= fleet.sessions.len()
        || workspace.sessions.len() != fleet.sessions.len()
        || !fleet
            .sessions
            .iter()
            .zip(&workspace.sessions)
            .all(|(s, (id, r))| fingerprint(s) == *id && valid(r, s.state.packets.len() as u64))
    {
        return Ok("Workspace mismatch · open same files in order");
    }
    for (s, (_, review)) in fleet.sessions.iter_mut().zip(workspace.sessions) {
        s.review = review;
    }
    fleet.ui.prefs = workspace.prefs;
    fleet.selected = workspace.selected;
    fleet.ui.saved = None;
    Ok("Loaded workspace")
}

fn valid(review: &Review, count: u64) -> bool {
    let clean = |s: &str, kind: Prompt| s.len() <= kind.limit() && !s.chars().any(char::is_control);
    review.selected <= count
        && clean(&review.label, Prompt::Label)
        && clean(&review.query, Prompt::Search)
        && review
            .notes
            .iter()
            .all(|(n, s)| (1..=count).contains(n) && clean(s, Prompt::Note))
}

fn write_new(path: &Path, data: &impl Serialize) -> Result<()> {
    publish(path, &serde_json::to_vec(data)?)
}

fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("workspace too large".into());
    }
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)?;
    Ok(())
}
