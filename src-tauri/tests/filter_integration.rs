use discord_admin_suite_lib::discord_core::filter::{
    AttachmentFilter, AuthorFilter, AuthorKindFilter, CompiledFilter, DatePreset, DateRangeFilter,
    FilterError, MediaChip, MessageFilter, ReactionGuard,
};
use discord_admin_suite_lib::discord_core::snowflake::{
    timestamp_ms_to_snowflake, DiscordAttachment, DiscordAuthor, DiscordMessage, DiscordReaction,
    FOURTEEN_DAYS_MS,
};
use discord_admin_suite_lib::discord_core::vault_registry::Snowflake;

const NOW_MS: u64 = 1_767_225_600_000; // 2026-01-01T00:00:00.000Z

fn make_sf(ts_ms: u64, seq: u64) -> Result<Snowflake, Box<dyn std::error::Error>> {
    let base = timestamp_ms_to_snowflake(ts_ms)?.as_u64()?;
    Ok(Snowflake::parse((base | seq).to_string())?)
}

fn make_msg(
    id: Snowflake,
    author_id: &str,
    bot: bool,
    pinned: bool,
    content: &str,
    attachments: Vec<DiscordAttachment>,
    reactions: Vec<DiscordReaction>,
) -> Result<DiscordMessage, Box<dyn std::error::Error>> {
    Ok(DiscordMessage {
        id,
        channel_id: Snowflake::parse("222222222222222222")?,
        author: DiscordAuthor {
            id: Snowflake::parse(author_id)?,
            username: if bot { "helper-bot" } else { "member" }.to_string(),
            global_name: None,
            bot,
        },
        content: content.to_string(),
        timestamp: "2026-01-01T00:00:00.000Z".to_string(),
        pinned,
        attachments,
        reactions,
        message_type: 0,
    })
}

fn make_att(
    id: &str,
    filename: &str,
    content_type: Option<&str>,
    size: u64,
) -> Result<DiscordAttachment, Box<dyn std::error::Error>> {
    Ok(DiscordAttachment {
        id: Snowflake::parse(id)?,
        filename: filename.to_string(),
        content_type: content_type.map(str::to_string),
        size,
        url: format!("https://cdn.discordapp.com/attachments/1/{id}/{filename}"),
        proxy_url: None,
        width: None,
        height: None,
    })
}

#[test]
fn default_filter_excludes_pinned_messages() -> Result<(), Box<dyn std::error::Error>> {
    let filter = MessageFilter::default();
    assert!(filter.exclude_pinned);

    let compiled = CompiledFilter::compile(&filter, NOW_MS)?;
    let pinned_msg = make_msg(
        make_sf(NOW_MS - 1_000, 1)?,
        "100",
        false,
        true,
        "keep me",
        vec![],
        vec![],
    )?;
    let normal_msg = make_msg(
        make_sf(NOW_MS - 2_000, 2)?,
        "100",
        false,
        false,
        "drop me",
        vec![],
        vec![],
    )?;

    let messages = [pinned_msg, normal_msg];
    let outcome = compiled.apply(&messages)?;
    assert_eq!(outcome.stats.total_scanned, 2);
    assert_eq!(outcome.stats.excluded_pinned, 1);
    assert_eq!(outcome.stats.matched_messages, 1);
    assert_eq!(outcome.matched_messages.len(), 1);
    assert!(!outcome.matched_messages[0].pinned);
    Ok(())
}

#[test]
fn date_presets_and_keep_recent_n_preserve_newest_records() -> Result<(), Box<dyn std::error::Error>>
{
    let m_newest = make_msg(
        make_sf(NOW_MS - 1_000, 1)?,
        "100",
        false,
        false,
        "n1",
        vec![],
        vec![],
    )?;
    let m_second = make_msg(
        make_sf(NOW_MS - 2_000, 2)?,
        "100",
        false,
        false,
        "n2",
        vec![],
        vec![],
    )?;
    let m_old = make_msg(
        make_sf(NOW_MS - FOURTEEN_DAYS_MS - 5_000, 3)?,
        "100",
        false,
        false,
        "old",
        vec![],
        vec![],
    )?;

    let filter = MessageFilter {
        date_range: DateRangeFilter {
            preset: DatePreset::OlderThan14Days,
            ..DateRangeFilter::default()
        },
        keep_recent_n: 1,
        ..MessageFilter::default()
    };
    let compiled = CompiledFilter::compile(&filter, NOW_MS)?;
    let messages = [m_old, m_newest, m_second];
    let outcome = compiled.apply(&messages)?;

    assert_eq!(outcome.stats.kept_recent, 1);
    assert_eq!(outcome.stats.excluded_date, 1);
    assert_eq!(outcome.stats.matched_messages, 1);
    assert_eq!(outcome.matched_messages[0].content, "old");
    Ok(())
}

#[test]
fn media_chips_mime_prefixes_extensions_and_size_bounds_filter_attachments(
) -> Result<(), Box<dyn std::error::Error>> {
    let img = make_att("10", "photo.PNG", Some("image/png; charset=utf-8"), 500)?;
    let vid = make_att("11", "clip.mp4", Some("video/mp4"), 5_000)?;
    let txt = make_att("12", "notes.txt", Some("text/plain"), 200)?;

    let msg_with_media = make_msg(
        make_sf(NOW_MS - 3_000, 1)?,
        "100",
        false,
        false,
        "check this",
        vec![img, vid, txt],
        vec![],
    )?;
    let msg_no_att = make_msg(
        make_sf(NOW_MS - 4_000, 2)?,
        "100",
        false,
        false,
        "no media",
        vec![],
        vec![],
    )?;

    let filter = MessageFilter {
        attachments: AttachmentFilter {
            require_attachments: true,
            media_chips: vec![MediaChip::Image],
            extensions: vec![".mp4".to_string()],
            max_size_bytes: Some(2_000),
            filename_regex: Some(r"^photo\.".to_string()),
            ..AttachmentFilter::default()
        },
        ..MessageFilter::default()
    };
    let compiled = CompiledFilter::compile(&filter, NOW_MS)?;
    let messages = [msg_with_media, msg_no_att];
    let outcome = compiled.apply(&messages)?;

    assert_eq!(outcome.stats.matched_messages, 1);
    assert_eq!(outcome.stats.excluded_attachments, 1);
    assert_eq!(outcome.stats.matched_attachments, 1);
    assert_eq!(outcome.matched_attachments[0].1[0].filename, "photo.PNG");
    Ok(())
}

#[test]
fn author_reaction_and_content_regex_predicates_compose() -> Result<(), Box<dyn std::error::Error>>
{
    let bot_msg = make_msg(
        make_sf(NOW_MS - 1_000, 1)?,
        "200",
        true,
        false,
        "ALERT: deploy failed",
        vec![],
        vec![DiscordReaction {
            count: 2,
            me: false,
        }],
    )?;
    let human_msg = make_msg(
        make_sf(NOW_MS - 2_000, 2)?,
        "201",
        false,
        false,
        "ALERT: human note",
        vec![],
        vec![DiscordReaction {
            count: 1,
            me: false,
        }],
    )?;
    let highly_reacted_bot = make_msg(
        make_sf(NOW_MS - 3_000, 3)?,
        "200",
        true,
        false,
        "ALERT: important",
        vec![],
        vec![DiscordReaction {
            count: 10,
            me: false,
        }],
    )?;
    let me_reacted_bot = make_msg(
        make_sf(NOW_MS - 4_000, 4)?,
        "200",
        true,
        false,
        "ALERT: saved",
        vec![],
        vec![DiscordReaction { count: 2, me: true }],
    )?;

    let filter = MessageFilter {
        author: AuthorFilter {
            kind: AuthorKindFilter::BotOnly,
            include_ids: vec![Snowflake::parse("200")?],
            exclude_ids: vec![],
        },
        reactions: ReactionGuard {
            min_total_reactions: Some(1),
            max_total_reactions: Some(5),
            exclude_if_me_reacted: true,
        },
        content_regex: Some(r"^ALERT: deploy".to_string()),
        ..MessageFilter::default()
    };
    let compiled = CompiledFilter::compile(&filter, NOW_MS)?;
    let messages = [bot_msg, human_msg, highly_reacted_bot, me_reacted_bot];
    let outcome = compiled.apply(&messages)?;

    assert_eq!(outcome.stats.matched_messages, 1);
    assert_eq!(outcome.stats.excluded_author, 1);
    assert_eq!(outcome.stats.excluded_reaction, 2);
    assert_eq!(outcome.matched_messages[0].content, "ALERT: deploy failed");
    Ok(())
}

#[test]
fn invalid_regex_date_range_and_size_range_fail_closed() {
    let bad_regex = MessageFilter {
        content_regex: Some("[unclosed".to_string()),
        ..MessageFilter::default()
    };
    assert!(matches!(
        CompiledFilter::compile(&bad_regex, NOW_MS),
        Err(FilterError::InvalidRegex {
            field: "content_regex",
            ..
        })
    ));

    let bad_dates = MessageFilter {
        date_range: DateRangeFilter {
            preset: DatePreset::Custom,
            after_unix_ms: Some(NOW_MS),
            before_unix_ms: Some(NOW_MS - 1),
        },
        ..MessageFilter::default()
    };
    assert!(matches!(
        CompiledFilter::compile(&bad_dates, NOW_MS),
        Err(FilterError::InvalidDateRange { .. })
    ));

    let bad_sizes = MessageFilter {
        attachments: AttachmentFilter {
            min_size_bytes: Some(500),
            max_size_bytes: Some(100),
            ..AttachmentFilter::default()
        },
        ..MessageFilter::default()
    };
    assert!(matches!(
        CompiledFilter::compile(&bad_sizes, NOW_MS),
        Err(FilterError::InvalidSizeRange { .. })
    ));
}
