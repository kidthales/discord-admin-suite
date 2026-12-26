//! Composable message and attachment filter pipeline for `discord_core`.
//!
//! Architectural invariants:
//! - Zero `tauri::` imports and zero ambient global credential statics.
//! - All wire types serialize in `snake_case`; 64-bit Snowflakes serialize strictly as decimal strings.
//! - `exclude_pinned` defaults to `true` to protect pinned channel records by default.
//! - Optional regular expressions compile with bounded NFA/DFA memory limits via `regex::RegexBuilder`.
//! - `keep_recent_n` protects the `N` newest messages (largest numeric Snowflake IDs) before
//!   applying downstream predicates.

use crate::discord_core::snowflake::{snowflake_to_timestamp_ms, SnowflakeError, FOURTEEN_DAYS_MS};
use crate::discord_core::snowflake::{DiscordAttachment, DiscordMessage};
use crate::discord_core::vault_registry::{Snowflake, VaultError};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;

/// Duration of 24 hours in milliseconds.
pub const ONE_DAY_MS: u64 = 24 * 60 * 60 * 1_000;

/// Duration of 7 days in milliseconds.
pub const SEVEN_DAYS_MS: u64 = 7 * ONE_DAY_MS;

/// Duration of 30 days in milliseconds.
pub const THIRTY_DAYS_MS: u64 = 30 * ONE_DAY_MS;

/// Maximum compiled regex NFA size limit (256 KiB).
pub const MAX_REGEX_SIZE_LIMIT: usize = 256 * 1024;

/// Maximum compiled regex DFA size limit (256 KiB).
pub const MAX_REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;

fn default_true() -> bool {
    true
}

/// Convenience date presets resolved relative to a caller-supplied `now_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatePreset {
    #[default]
    All,
    Last24Hours,
    Last7Days,
    Last14Days,
    Last30Days,
    OlderThan14Days,
    OlderThan30Days,
    Custom,
}

/// Date range predicate evaluated against each message's Snowflake timestamp (UTC ms).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DateRangeFilter {
    #[serde(default)]
    pub preset: DatePreset,
    /// Inclusive lower bound (UTC Unix ms). Used when `preset == Custom`.
    #[serde(default)]
    pub after_unix_ms: Option<u64>,
    /// Inclusive upper bound (UTC Unix ms). Used when `preset == Custom`.
    #[serde(default)]
    pub before_unix_ms: Option<u64>,
}

impl DateRangeFilter {
    /// Resolves `(after_unix_ms, before_unix_ms)` inclusive bounds relative to `now_ms`.
    pub fn resolve_bounds(&self, now_ms: u64) -> Result<(Option<u64>, Option<u64>), FilterError> {
        let (after, before) = match self.preset {
            DatePreset::All => (None, None),
            DatePreset::Last24Hours => (Some(now_ms.saturating_sub(ONE_DAY_MS)), Some(now_ms)),
            DatePreset::Last7Days => (Some(now_ms.saturating_sub(SEVEN_DAYS_MS)), Some(now_ms)),
            DatePreset::Last14Days => (Some(now_ms.saturating_sub(FOURTEEN_DAYS_MS)), Some(now_ms)),
            DatePreset::Last30Days => (Some(now_ms.saturating_sub(THIRTY_DAYS_MS)), Some(now_ms)),
            DatePreset::OlderThan14Days => (None, Some(now_ms.saturating_sub(FOURTEEN_DAYS_MS))),
            DatePreset::OlderThan30Days => (None, Some(now_ms.saturating_sub(THIRTY_DAYS_MS))),
            DatePreset::Custom => (self.after_unix_ms, self.before_unix_ms),
        };

        if let (Some(lo), Some(hi)) = (after, before) {
            if lo > hi {
                return Err(FilterError::InvalidDateRange {
                    after_unix_ms: lo,
                    before_unix_ms: hi,
                });
            }
        }
        Ok((after, before))
    }
}

/// Author account classification predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorKindFilter {
    #[default]
    Any,
    HumanOnly,
    BotOnly,
}

/// Author filter combining bot/human kind with optional Snowflake allow/deny lists.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthorFilter {
    #[serde(default)]
    pub kind: AuthorKindFilter,
    /// When non-empty, only messages authored by one of these Snowflakes match.
    #[serde(default)]
    pub include_ids: Vec<Snowflake>,
    /// Messages authored by any of these Snowflakes are always excluded.
    #[serde(default)]
    pub exclude_ids: Vec<Snowflake>,
}

/// High-level media category chips matching common MIME types and file extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaChip {
    Image,
    Video,
    Audio,
    Document,
    Archive,
}

impl MediaChip {
    /// Returns `true` when the normalized lowercase MIME type or extension matches this chip.
    pub fn matches(self, content_type_lower: Option<&str>, ext_lower: Option<&str>) -> bool {
        let mime_match = match content_type_lower {
            Some(mime) => match self {
                Self::Image => mime.starts_with("image/"),
                Self::Video => mime.starts_with("video/"),
                Self::Audio => mime.starts_with("audio/"),
                Self::Document => {
                    mime.starts_with("text/")
                        || mime == "application/pdf"
                        || mime.starts_with("application/vnd.openxmlformats-officedocument.")
                        || mime == "application/msword"
                        || mime == "application/rtf"
                }
                Self::Archive => matches!(
                    mime,
                    "application/zip"
                        | "application/x-tar"
                        | "application/gzip"
                        | "application/x-7z-compressed"
                        | "application/x-rar-compressed"
                        | "application/vnd.rar"
                        | "application/x-bzip2"
                        | "application/x-xz"
                ),
            },
            None => false,
        };

        if mime_match {
            return true;
        }

        match ext_lower {
            Some(ext) => match self {
                Self::Image => matches!(
                    ext,
                    "png"
                        | "jpg"
                        | "jpeg"
                        | "gif"
                        | "webp"
                        | "bmp"
                        | "svg"
                        | "avif"
                        | "heic"
                        | "tiff"
                ),
                Self::Video => matches!(
                    ext,
                    "mp4" | "mov" | "webm" | "mkv" | "avi" | "flv" | "wmv" | "m4v"
                ),
                Self::Audio => matches!(
                    ext,
                    "mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" | "opus" | "wma"
                ),
                Self::Document => matches!(
                    ext,
                    "pdf"
                        | "txt"
                        | "md"
                        | "csv"
                        | "json"
                        | "doc"
                        | "docx"
                        | "xls"
                        | "xlsx"
                        | "ppt"
                        | "pptx"
                        | "rtf"
                        | "odt"
                ),
                Self::Archive => {
                    matches!(
                        ext,
                        "zip" | "tar" | "gz" | "tgz" | "7z" | "rar" | "bz2" | "xz"
                    )
                }
            },
            None => false,
        }
    }
}

/// Composable attachment-level filter criteria.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AttachmentFilter {
    /// When `true`, messages with zero matching attachments are excluded.
    #[serde(default)]
    pub require_attachments: bool,
    /// When non-empty, an attachment must match at least one media chip.
    #[serde(default)]
    pub media_chips: Vec<MediaChip>,
    /// Case-insensitive MIME prefix list (e.g. `"image/"`, `"video/mp4"`).
    #[serde(default)]
    pub mime_prefixes: Vec<String>,
    /// Case-insensitive file extension list (leading `.` optional, e.g. `"png"` or `".webm"`).
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub min_size_bytes: Option<u64>,
    #[serde(default)]
    pub max_size_bytes: Option<u64>,
    /// Optional bounded regex matched against `attachment.filename`.
    #[serde(default)]
    pub filename_regex: Option<String>,
}

/// Reaction-based preservation guards evaluated against summed `reactions[].count`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReactionGuard {
    /// Minimum total reactions required for a message to match.
    #[serde(default)]
    pub min_total_reactions: Option<u32>,
    /// Maximum total reactions allowed; messages exceeding this count are preserved (excluded).
    #[serde(default)]
    pub max_total_reactions: Option<u32>,
    /// When `true`, messages where `reactions[].me == true` on any entry are excluded.
    #[serde(default)]
    pub exclude_if_me_reacted: bool,
}

/// Top-level composable message and attachment filter specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageFilter {
    /// Protects pinned messages by default (`true`).
    #[serde(default = "default_true")]
    pub exclude_pinned: bool,
    #[serde(default)]
    pub date_range: DateRangeFilter,
    #[serde(default)]
    pub author: AuthorFilter,
    #[serde(default)]
    pub attachments: AttachmentFilter,
    #[serde(default)]
    pub reactions: ReactionGuard,
    /// Optional bounded regex matched against `message.content`.
    #[serde(default)]
    pub content_regex: Option<String>,
    /// Number of newest messages (by numeric Snowflake ID) to preserve unconditionally.
    #[serde(default)]
    pub keep_recent_n: usize,
}

impl Default for MessageFilter {
    fn default() -> Self {
        Self {
            exclude_pinned: true,
            date_range: DateRangeFilter::default(),
            author: AuthorFilter::default(),
            attachments: AttachmentFilter::default(),
            reactions: ReactionGuard::default(),
            content_regex: None,
            keep_recent_n: 0,
        }
    }
}

/// Errors produced when compiling or evaluating a [`MessageFilter`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FilterError {
    #[error("invalid regex for '{field}' ('{pattern}'): {reason}")]
    InvalidRegex {
        field: &'static str,
        pattern: String,
        reason: String,
    },

    #[error(
        "invalid date range: after_unix_ms ({after_unix_ms}) > before_unix_ms ({before_unix_ms})"
    )]
    InvalidDateRange {
        after_unix_ms: u64,
        before_unix_ms: u64,
    },

    #[error(
        "invalid attachment size range: min_size_bytes ({min_size_bytes}) > max_size_bytes ({max_size_bytes})"
    )]
    InvalidSizeRange {
        min_size_bytes: u64,
        max_size_bytes: u64,
    },

    #[error(transparent)]
    Snowflake(#[from] SnowflakeError),

    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Reason a single message was excluded by [`CompiledFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExclusionReason {
    Pinned,
    Date,
    Author,
    Reaction,
    Regex,
    Attachments,
}

/// Deterministic summary counts produced by [`CompiledFilter::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct FilterStats {
    pub total_scanned: usize,
    pub kept_recent: usize,
    pub excluded_pinned: usize,
    pub excluded_date: usize,
    pub excluded_author: usize,
    pub excluded_reaction: usize,
    pub excluded_regex: usize,
    pub excluded_attachments: usize,
    pub matched_messages: usize,
    pub matched_attachments: usize,
}

/// Output of applying a [`CompiledFilter`] across a slice of channel messages.
#[derive(Debug)]
pub struct FilterOutcome<'a> {
    /// Matching messages ordered strictly descending by numeric Snowflake ID (newest first).
    pub matched_messages: Vec<&'a DiscordMessage>,
    /// Subset of `matched_messages` paired with their matching attachments.
    pub matched_attachments: Vec<(&'a DiscordMessage, Vec<&'a DiscordAttachment>)>,
    pub stats: FilterStats,
}

/// Validated, pre-compiled filter ready for deterministic evaluation.
#[derive(Debug)]
pub struct CompiledFilter {
    exclude_pinned: bool,
    after_unix_ms: Option<u64>,
    before_unix_ms: Option<u64>,
    author_kind: AuthorKindFilter,
    author_include: HashSet<String>,
    author_exclude: HashSet<String>,
    require_attachments: bool,
    media_chips: Vec<MediaChip>,
    mime_prefixes: Vec<String>,
    extensions: Vec<String>,
    min_size_bytes: Option<u64>,
    max_size_bytes: Option<u64>,
    filename_regex: Option<Regex>,
    content_regex: Option<Regex>,
    min_total_reactions: Option<u32>,
    max_total_reactions: Option<u32>,
    exclude_if_me_reacted: bool,
    keep_recent_n: usize,
}

fn compile_bounded_regex(field: &'static str, pattern: &str) -> Result<Regex, FilterError> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE_LIMIT)
        .dfa_size_limit(MAX_REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|err| FilterError::InvalidRegex {
            field,
            pattern: pattern.to_string(),
            reason: err.to_string(),
        })
}

fn normalized_extension(filename: &str) -> Option<String> {
    let base = filename.rsplit(['/', '\\']).next().unwrap_or(filename);
    let (_, ext) = base.rsplit_once('.')?;
    let trimmed = ext.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn normalized_mime(content_type: Option<&str>) -> Option<String> {
    let raw = content_type?;
    let media_type = raw.split(';').next().unwrap_or(raw).trim();
    if media_type.is_empty() {
        return None;
    }
    Some(media_type.to_ascii_lowercase())
}

impl CompiledFilter {
    /// Compiles and validates `filter`, resolving relative date presets against `now_ms`.
    pub fn compile(filter: &MessageFilter, now_ms: u64) -> Result<Self, FilterError> {
        let (after_unix_ms, before_unix_ms) = filter.date_range.resolve_bounds(now_ms)?;

        if let (Some(min_b), Some(max_b)) = (
            filter.attachments.min_size_bytes,
            filter.attachments.max_size_bytes,
        ) {
            if min_b > max_b {
                return Err(FilterError::InvalidSizeRange {
                    min_size_bytes: min_b,
                    max_size_bytes: max_b,
                });
            }
        }

        let filename_regex = match &filter.attachments.filename_regex {
            Some(pat) if !pat.is_empty() => {
                Some(compile_bounded_regex("attachments.filename_regex", pat)?)
            }
            _ => None,
        };

        let content_regex = match &filter.content_regex {
            Some(pat) if !pat.is_empty() => Some(compile_bounded_regex("content_regex", pat)?),
            _ => None,
        };

        let author_include = filter
            .author
            .include_ids
            .iter()
            .map(|id| id.as_str().to_string())
            .collect();
        let author_exclude = filter
            .author
            .exclude_ids
            .iter()
            .map(|id| id.as_str().to_string())
            .collect();

        let mime_prefixes = filter
            .attachments
            .mime_prefixes
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();

        let extensions = filter
            .attachments
            .extensions
            .iter()
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();

        Ok(Self {
            exclude_pinned: filter.exclude_pinned,
            after_unix_ms,
            before_unix_ms,
            author_kind: filter.author.kind,
            author_include,
            author_exclude,
            require_attachments: filter.attachments.require_attachments,
            media_chips: filter.attachments.media_chips.clone(),
            mime_prefixes,
            extensions,
            min_size_bytes: filter.attachments.min_size_bytes,
            max_size_bytes: filter.attachments.max_size_bytes,
            filename_regex,
            content_regex,
            min_total_reactions: filter.reactions.min_total_reactions,
            max_total_reactions: filter.reactions.max_total_reactions,
            exclude_if_me_reacted: filter.reactions.exclude_if_me_reacted,
            keep_recent_n: filter.keep_recent_n,
        })
    }

    /// Returns `true` when `att` satisfies all configured attachment predicates.
    pub fn matches_attachment(&self, att: &DiscordAttachment) -> bool {
        if let Some(min_b) = self.min_size_bytes {
            if att.size < min_b {
                return false;
            }
        }
        if let Some(max_b) = self.max_size_bytes {
            if att.size > max_b {
                return false;
            }
        }

        let mime = normalized_mime(att.content_type.as_deref());
        let ext = normalized_extension(&att.filename);

        let has_type_constraint = !self.media_chips.is_empty()
            || !self.mime_prefixes.is_empty()
            || !self.extensions.is_empty();

        if has_type_constraint {
            let chip_ok = self
                .media_chips
                .iter()
                .any(|chip| chip.matches(mime.as_deref(), ext.as_deref()));
            let mime_ok = mime.as_deref().is_some_and(|m| {
                self.mime_prefixes
                    .iter()
                    .any(|prefix| m.starts_with(prefix))
            });
            let ext_ok = ext
                .as_deref()
                .is_some_and(|e| self.extensions.iter().any(|allowed| allowed == e));

            if !(chip_ok || mime_ok || ext_ok) {
                return false;
            }
        }

        if let Some(re) = &self.filename_regex {
            if !re.is_match(&att.filename) {
                return false;
            }
        }

        true
    }

    /// Returns references to all attachments on `msg` matching the attachment predicate.
    pub fn matching_attachments<'a>(&self, msg: &'a DiscordMessage) -> Vec<&'a DiscordAttachment> {
        msg.attachments
            .iter()
            .filter(|att| self.matches_attachment(att))
            .collect()
    }

    fn evaluate_message<'a>(
        &self,
        msg: &'a DiscordMessage,
    ) -> Result<Result<Vec<&'a DiscordAttachment>, ExclusionReason>, FilterError> {
        if self.exclude_pinned && msg.pinned {
            return Ok(Err(ExclusionReason::Pinned));
        }

        if self.after_unix_ms.is_some() || self.before_unix_ms.is_some() {
            let created_ms = snowflake_to_timestamp_ms(&msg.id)?;
            if let Some(lo) = self.after_unix_ms {
                if created_ms < lo {
                    return Ok(Err(ExclusionReason::Date));
                }
            }
            if let Some(hi) = self.before_unix_ms {
                if created_ms > hi {
                    return Ok(Err(ExclusionReason::Date));
                }
            }
        }

        match self.author_kind {
            AuthorKindFilter::Any => {}
            AuthorKindFilter::HumanOnly if msg.author.bot => {
                return Ok(Err(ExclusionReason::Author));
            }
            AuthorKindFilter::BotOnly if !msg.author.bot => {
                return Ok(Err(ExclusionReason::Author));
            }
            _ => {}
        }

        let author_id = msg.author.id.as_str();
        if self.author_exclude.contains(author_id) {
            return Ok(Err(ExclusionReason::Author));
        }
        if !self.author_include.is_empty() && !self.author_include.contains(author_id) {
            return Ok(Err(ExclusionReason::Author));
        }

        if self.exclude_if_me_reacted && msg.reactions.iter().any(|r| r.me) {
            return Ok(Err(ExclusionReason::Reaction));
        }
        if self.min_total_reactions.is_some() || self.max_total_reactions.is_some() {
            let total: u32 = msg
                .reactions
                .iter()
                .fold(0u32, |acc, r| acc.saturating_add(r.count));
            if let Some(min_r) = self.min_total_reactions {
                if total < min_r {
                    return Ok(Err(ExclusionReason::Reaction));
                }
            }
            if let Some(max_r) = self.max_total_reactions {
                if total > max_r {
                    return Ok(Err(ExclusionReason::Reaction));
                }
            }
        }

        if let Some(re) = &self.content_regex {
            if !re.is_match(&msg.content) {
                return Ok(Err(ExclusionReason::Regex));
            }
        }

        let matched_atts = self.matching_attachments(msg);
        if self.require_attachments && matched_atts.is_empty() {
            return Ok(Err(ExclusionReason::Attachments));
        }

        Ok(Ok(matched_atts))
    }

    /// Evaluates message-level and attachment predicates on a single message (ignores `keep_recent_n`).
    pub fn matches_message(&self, msg: &DiscordMessage) -> Result<bool, FilterError> {
        Ok(self.evaluate_message(msg)?.is_ok())
    }

    /// Sorts `messages` descending by numeric Snowflake ID, protects `keep_recent_n`, and filters the rest.
    pub fn apply<'a>(
        &self,
        messages: &'a [DiscordMessage],
    ) -> Result<FilterOutcome<'a>, FilterError> {
        let mut keyed: Vec<(u64, &'a DiscordMessage)> = Vec::with_capacity(messages.len());
        for msg in messages {
            keyed.push((msg.id.as_u64()?, msg));
        }
        keyed.sort_by(|(a, _), (b, _)| b.cmp(a));

        let mut stats = FilterStats {
            total_scanned: keyed.len(),
            ..FilterStats::default()
        };
        let mut matched_messages: Vec<&'a DiscordMessage> = Vec::new();
        let mut matched_attachments: Vec<(&'a DiscordMessage, Vec<&'a DiscordAttachment>)> =
            Vec::new();

        let keep_count = self.keep_recent_n.min(keyed.len());
        stats.kept_recent = keep_count;

        for (_, msg) in keyed.into_iter().skip(keep_count) {
            match self.evaluate_message(msg)? {
                Ok(atts) => {
                    stats.matched_messages += 1;
                    stats.matched_attachments += atts.len();
                    if !atts.is_empty() {
                        matched_attachments.push((msg, atts));
                    }
                    matched_messages.push(msg);
                }
                Err(ExclusionReason::Pinned) => stats.excluded_pinned += 1,
                Err(ExclusionReason::Date) => stats.excluded_date += 1,
                Err(ExclusionReason::Author) => stats.excluded_author += 1,
                Err(ExclusionReason::Reaction) => stats.excluded_reaction += 1,
                Err(ExclusionReason::Regex) => stats.excluded_regex += 1,
                Err(ExclusionReason::Attachments) => stats.excluded_attachments += 1,
            }
        }

        Ok(FilterOutcome {
            matched_messages,
            matched_attachments,
            stats,
        })
    }
}
