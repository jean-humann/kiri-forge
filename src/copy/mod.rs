//! COPY and ADD applied to file trees.
//!
//! These are the file actions of a BuildKit file op (copy, mkdir, mkfile,
//! rm, symlink) run on plain directories: a source root and a destination
//! root handed in by the caller. Nothing here knows about layers, images or
//! the engine; the caller turns the destination folder into a layer.
//!
//! The behaviour is BuildKit v0.33.1's, checked against the golden vectors
//! in `golden/vectors/copy.json`. Every path a COPY names is resolved
//! inside its root the way BuildKit's scoped paths are: symlinks are
//! followed, but an absolute target or a `..` never leaves the root.
//!
//! The content checksum of a copy source (the cache key input) can be
//! planned before the copy and finished after it, so that every regular
//! file the copy reads is hashed from the same read ([`HashCache`]).

mod checksum;
mod error;
mod fsutil;
mod gopath;
mod mode;
mod pattern;
mod rootpath;
pub(crate) mod sys;
mod tar;
mod tree;
mod unpack;
mod user;

use std::path::Path;

pub use checksum::{ChecksumOpts, ChecksumPlan, HashCache, HeldHash, checksum, plan_checksum, plan_checksum_filtered, plan_checksum_in, stat_times};
pub(crate) use checksum::{EntryDigest, entry_digest};
pub use error::Error;
pub use tree::{Body, Tree, TreeEntry, TreeKind};
pub use unpack::{ContextLimits, NO_DECOMPRESSOR, is_archive, unpack_context};
pub(crate) use unpack::archive_max_time;
pub use user::read_user;

/// A uid and gid to give every entry a copy writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
}

/// One half of `--chown`: a numeric id or a name looked up in the
/// destination's `/etc/passwd` or `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserOpt {
    ById(u32),
    ByName(String),
}

/// `--chown` as the frontend sends it (LLB `ChownOpt`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChownOpt {
    pub user: Option<UserOpt>,
    pub group: Option<UserOpt>,
}

/// LLB `FileActionCopy`. `mode` None is the protocol's -1 (keep the source
/// mode); `timestamp` is nanoseconds since the epoch, None for -1.
#[derive(Debug, Clone, Default)]
pub struct CopyAction {
    pub src: String,
    pub dest: String,
    pub owner: Option<ChownOpt>,
    pub mode: Option<u32>,
    pub mode_str: String,
    pub follow_symlink: bool,
    pub dir_copy_contents: bool,
    pub attempt_unpack: bool,
    pub create_dest_path: bool,
    pub allow_wildcard: bool,
    pub allow_empty_wildcard: bool,
    pub timestamp: Option<i64>,
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub required_paths: Vec<String>,
    pub always_replace_existing_dest_paths: bool,
    /// The owner every source entry is read as, whatever its owner on disk:
    /// the build context, whose files BuildKit's client sends as root's.
    /// Entries ADD unpacks from an archive keep the archive's owners. None
    /// keeps each entry's own (another stage, an image).
    pub source_owner: Option<User>,
    /// The bounds of an archive ADD unpacks (`attempt_unpack`): the
    /// build's; None takes the defaults (`ContextLimits::default`).
    pub unpack_limits: Option<ContextLimits>,
}

/// LLB `FileActionMkDir`.
#[derive(Debug, Clone, Default)]
pub struct MkdirAction {
    pub path: String,
    pub mode: u32,
    pub make_parents: bool,
    pub owner: Option<ChownOpt>,
    pub timestamp: Option<i64>,
}

/// LLB `FileActionMkFile`.
#[derive(Debug, Clone, Default)]
pub struct MkfileAction {
    pub path: String,
    pub mode: u32,
    pub data: Vec<u8>,
    pub owner: Option<ChownOpt>,
    pub timestamp: Option<i64>,
}

/// LLB `FileActionRm`.
#[derive(Debug, Clone, Default)]
pub struct RmAction {
    pub path: String,
    pub allow_not_found: bool,
    pub allow_wildcard: bool,
}

/// LLB `FileActionSymlink`.
#[derive(Debug, Clone, Default)]
pub struct SymlinkAction {
    pub oldpath: String,
    pub newpath: String,
    pub owner: Option<ChownOpt>,
    pub timestamp: Option<i64>,
}

/// Runs a copy action from `src_root` into `dest_root`. `user` is the owner
/// [`read_user`] resolved for the action's `--chown`. When `hashes` is
/// given, every regular file copied is hashed from the bytes copied, for a
/// later [`ChecksumPlan::digest`].
pub fn copy(
    src_root: &Path,
    dest_root: &Path,
    action: &CopyAction,
    user: Option<User>,
    hashes: Option<&HashCache>,
) -> Result<(), Error> {
    fsutil::docopy(src_root, dest_root, action, user, hashes, None)
}

/// Decides which entries of a source tree a copy sees: called with a path
/// relative to the source root (`a/b.txt`, no leading `/`) and whether it is
/// a directory; false hides the entry, and a hidden directory hides
/// everything below it. A hidden entry is treated as missing everywhere:
/// in source paths, wildcard matches, symlinks resolved through it, the
/// directory walk, ADD's archive check and the checksum
/// ([`plan_checksum_filtered`]). This lets a COPY read the build context
/// in place with `.dockerignore` applied, instead of from a filtered copy.
pub type SourceFilter = dyn Fn(&Path, bool) -> bool;

/// [`copy`] with the source seen through `filter`.
pub fn copy_filtered(
    src_root: &Path,
    dest_root: &Path,
    action: &CopyAction,
    user: Option<User>,
    hashes: Option<&HashCache>,
    filter: Option<&SourceFilter>,
) -> Result<(), Error> {
    fsutil::docopy(src_root, dest_root, action, user, hashes, filter)
}

/// [`copy_filtered`] from the build context opened as `ctx`: every lookup
/// of the source beneath its handle, as its caller; the destination is
/// written with the engine's own rights.
pub fn copy_in_context(
    ctx: &crate::context::Root,
    dest_root: &Path,
    action: &CopyAction,
    user: Option<User>,
    hashes: Option<&HashCache>,
    filter: Option<&SourceFilter>,
) -> Result<(), Error> {
    fsutil::docopy_in(ctx.path(), Some(ctx), dest_root, action, user, hashes, filter)
}

/// Runs a mkdir action inside `root`.
pub fn mkdir(root: &Path, action: &MkdirAction, user: Option<User>) -> Result<(), Error> {
    fsutil::mkdir_action(root, action, user)
}

/// Runs a mkfile action inside `root`.
pub fn mkfile(root: &Path, action: &MkfileAction, user: Option<User>) -> Result<(), Error> {
    fsutil::mkfile_action(root, action, user)
}

/// Runs a rm action inside `root`.
pub fn rm(root: &Path, action: &RmAction) -> Result<(), Error> {
    fsutil::rm_action(root, action)
}

/// Runs a symlink action inside `root`.
pub fn symlink(root: &Path, action: &SymlinkAction, user: Option<User>) -> Result<(), Error> {
    fsutil::symlink_action(root, action, user)
}

/// The selector and options BuildKit's file op computes the cache-key
/// checksum of a copy source with (`solver/llbsolver/ops/file.go`).
pub fn checksum_selector(action: &CopyAction) -> (String, ChecksumOpts) {
    let sel = gopath::join(&["/", &action.src]);
    let opts = ChecksumOpts {
        follow_links: action.follow_symlink,
        wildcard: action.allow_wildcard && fsutil::contains_wildcards(&sel),
        include_patterns: action.include_patterns.clone(),
        exclude_patterns: action.exclude_patterns.clone(),
        required_paths: action.required_paths.clone(),
    };
    (sel, opts)
}
