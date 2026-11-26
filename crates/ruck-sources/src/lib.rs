use bstr::ByteSlice;
use gix::diff::blob::intern::InternedInput;
use gix::diff::blob::{Algorithm, Sink};
use gix::status::tree_index::TrackRenames;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("failed to open git repository: {0}")]
    RepoOpen(String),
    #[error("git index/tree status error: {0}")]
    GitStatus(String),
    #[error("git object error: {0}")]
    GitObject(String),
}

#[derive(Debug, Clone)]
pub struct AddedLine {
    pub line_num: u32,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StagedFileDiff {
    pub path: String,
    pub added_lines: Vec<AddedLine>,
}

/// Extracts only staged (`HEAD` -> `.git/index`) added/modified lines using native `gix`,
/// without spawning `git` subprocesses or walking commit history.
pub fn collect_staged_hunks(repo_path: &Path) -> Result<Vec<StagedFileDiff>, SourceError> {
    let repo = gix::open_opts(repo_path, gix::open::Options::isolated())
        .map_err(|e| SourceError::RepoOpen(e.to_string()))?;

    let head_tree_id = match repo.head_commit() {
        Ok(commit) => commit
            .tree_id()
            .map_err(|e| SourceError::GitObject(e.to_string()))?
            .detach(),
        Err(_) => gix::ObjectId::empty_tree(repo.object_hash()),
    };

    let index = repo
        .index_or_empty()
        .map_err(|e| SourceError::GitStatus(e.to_string()))?;

    let mut staged_files = Vec::new();
    let mut changes = Vec::new();

    repo.tree_index_status(
        &head_tree_id,
        &index,
        None,
        TrackRenames::Disabled,
        |change, _, _| {
            changes.push(change.into_owned());
            Ok::<_, std::convert::Infallible>(gix::diff::index::Action::Continue)
        },
    )
    .map_err(|e| SourceError::GitStatus(e.to_string()))?;

    for change in changes {
        use gix::diff::index::Change;
        match change {
            Change::Addition { location, id, .. } => {
                let blob = repo
                    .find_object(id.into_owned())
                    .map_err(|e| SourceError::GitObject(e.to_string()))?;
                if is_binary_sample(&blob.data) {
                    continue;
                }
                let added_lines = split_all_lines(&blob.data);
                if !added_lines.is_empty() {
                    staged_files.push(StagedFileDiff {
                        path: location.to_str_lossy().into_owned(),
                        added_lines,
                    });
                }
            }
            Change::Modification {
                location,
                previous_id,
                id,
                ..
            }
            | Change::Rewrite {
                location,
                source_id: previous_id,
                id,
                ..
            } => {
                let old_blob = repo
                    .find_object(previous_id.into_owned())
                    .map_err(|e| SourceError::GitObject(e.to_string()))?;
                let new_blob = repo
                    .find_object(id.into_owned())
                    .map_err(|e| SourceError::GitObject(e.to_string()))?;
                if is_binary_sample(&new_blob.data) {
                    continue;
                }
                let added_lines = diff_added_lines(&old_blob.data, &new_blob.data);
                if !added_lines.is_empty() {
                    staged_files.push(StagedFileDiff {
                        path: location.to_str_lossy().into_owned(),
                        added_lines,
                    });
                }
            }
            Change::Deletion { .. } => {}
        }
    }

    Ok(staged_files)
}

fn is_binary_sample(data: &[u8]) -> bool {
    let sample_len = data.len().min(8192);
    data[..sample_len].contains(&0)
}

fn split_all_lines(data: &[u8]) -> Vec<AddedLine> {
    data.split(|&b| b == b'\n')
        .enumerate()
        .filter_map(|(idx, line)| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                None
            } else {
                Some(AddedLine {
                    line_num: (idx + 1) as u32,
                    content: line.to_vec(),
                })
            }
        })
        .collect()
}

struct AddedLineSink<'a> {
    new_lines: Vec<&'a [u8]>,
    added: Vec<AddedLine>,
}

impl<'a> Sink for AddedLineSink<'a> {
    type Out = Vec<AddedLine>;

    fn process_change(&mut self, _before: std::ops::Range<u32>, after: std::ops::Range<u32>) {
        for idx in after {
            if let Some(&line) = self.new_lines.get(idx as usize) {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if !line.is_empty() {
                    self.added.push(AddedLine {
                        line_num: idx + 1,
                        content: line.to_vec(),
                    });
                }
            }
        }
    }

    fn finish(self) -> Self::Out {
        self.added
    }
}

fn diff_added_lines(old_data: &[u8], new_data: &[u8]) -> Vec<AddedLine> {
    let input = InternedInput::new(old_data, new_data);
    let new_lines: Vec<&[u8]> = new_data.split(|&b| b == b'\n').collect();
    let sink = AddedLineSink {
        new_lines,
        added: Vec::new(),
    };
    gix::diff::blob::diff(Algorithm::Histogram, &input, sink)
}
