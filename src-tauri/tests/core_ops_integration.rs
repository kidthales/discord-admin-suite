use discord_admin_suite_lib::discord_core::client::{
    Clock, DiscordRestClient, GovernorConfig, HttpMethod, HttpRequest, HttpResponse, HttpTransport,
    TransportError,
};
use discord_admin_suite_lib::discord_core::harvester::{
    self, CdnTransport, HarvestManifest, HarvestRequest, HarvesterConfig, HarvesterError,
};
use discord_admin_suite_lib::discord_core::lease::{FirewallViolation, LeaseManager};
use discord_admin_suite_lib::discord_core::purger::{
    self, PurgeConfig, PurgeControl, PurgePhase, PurgeRequest, PurgerError,
};
use discord_admin_suite_lib::discord_core::snowflake::{
    timestamp_ms_to_snowflake, DiscordAttachment, DiscordAuthor, DiscordMessage, FOURTEEN_DAYS_MS,
};
use discord_admin_suite_lib::discord_core::vault_registry::{
    format_harvest_folder_name, CredentialStatus, ServerVault, Snowflake,
};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const NOW_MS: u64 = 1_750_000_000_000;
const GUILD_A: &str = "111111111111114821";
const GUILD_B: &str = "222222222222229314";
const CHANNEL_ID: &str = "333333333333333333";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "discord-admin-suite-coreops-{label}-{}",
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct RecordingClock {
    now: Instant,
    sleeps: Arc<Mutex<Vec<Duration>>>,
}

impl RecordingClock {
    fn new() -> Self {
        Self {
            now: Instant::now(),
            sleeps: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Clock for RecordingClock {
    fn now(&self) -> Instant {
        self.now
    }

    fn sleep(&self, duration: Duration) {
        if let Ok(mut g) = self.sleeps.lock() {
            g.push(duration);
        }
    }
}

#[derive(Default)]
struct SpyTransportState {
    responses: VecDeque<HttpResponse>,
    requests: Vec<HttpRequest>,
}

#[derive(Clone, Default)]
struct SpyTransport(Arc<Mutex<SpyTransportState>>);

impl SpyTransport {
    fn with_responses(responses: Vec<HttpResponse>) -> Self {
        Self(Arc::new(Mutex::new(SpyTransportState {
            responses: responses.into(),
            requests: Vec::new(),
        })))
    }

    fn channel_meta_response(channel_id: &str, guild_id: &str, name: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: format!(r#"{{"id":"{channel_id}","guild_id":"{guild_id}","name":"{name}"}}"#),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.0
            .lock()
            .map(|g| g.requests.clone())
            .unwrap_or_default()
    }
}

impl HttpTransport for SpyTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut g = self
            .0
            .lock()
            .map_err(|_| TransportError::Connection("poisoned".to_string()))?;
        g.requests.push(request.clone());
        Ok(g.responses.pop_front().unwrap_or(HttpResponse {
            status: 204,
            headers: Vec::new(),
            body: String::new(),
        }))
    }
}

type MockBlobMap = Arc<Mutex<HashMap<String, Result<Vec<u8>, String>>>>;

#[derive(Clone, Default)]
struct MockCdn {
    blobs: MockBlobMap,
    calls: Arc<Mutex<Vec<String>>>,
}

impl MockCdn {
    fn insert_ok(&self, url: &str, bytes: &[u8]) {
        if let Ok(mut m) = self.blobs.lock() {
            m.insert(url.to_string(), Ok(bytes.to_vec()));
        }
    }

    fn insert_err(&self, url: &str, reason: &str) {
        if let Ok(mut m) = self.blobs.lock() {
            m.insert(url.to_string(), Err(reason.to_string()));
        }
    }
}

impl CdnTransport for MockCdn {
    fn open_stream(&self, url: &str) -> Result<Box<dyn Read>, String> {
        if let Ok(mut c) = self.calls.lock() {
            c.push(url.to_string());
        }
        let entry = self
            .blobs
            .lock()
            .map_err(|_| "poisoned".to_string())?
            .get(url)
            .cloned()
            .ok_or_else(|| format!("missing mock blob for {url}"))?;
        entry.map(|bytes| Box::new(Cursor::new(bytes)) as Box<dyn Read>)
    }
}

fn make_vault(base_dir: &Path, guild_name: &str, guild_id: &str) -> Result<ServerVault, String> {
    let gid = Snowflake::parse(guild_id).map_err(|e| e.to_string())?;
    Ok(ServerVault {
        context_id: format!("ctx-{guild_id}"),
        harvest_folder_name: format_harvest_folder_name(guild_name, &gid),
        guild_id: gid,
        guild_name: guild_name.to_string(),
        bot_app_id: Snowflake::parse("900000000000000001").map_err(|e| e.to_string())?,
        harvest_base_dir: base_dir.to_path_buf(),
        audit_export_dir: base_dir.join("exports"),
        credential_status: CredentialStatus::Present,
        enrolled_at_unix_ms: NOW_MS,
        token_rotated_at_unix_ms: NOW_MS,
    })
}

fn make_msg(
    ts_ms: u64,
    attachments: Vec<DiscordAttachment>,
) -> Result<DiscordMessage, Box<dyn std::error::Error>> {
    Ok(DiscordMessage {
        id: timestamp_ms_to_snowflake(ts_ms)?,
        channel_id: Snowflake::parse(CHANNEL_ID)?,
        author: DiscordAuthor {
            id: Snowflake::parse("700000000000000001")?,
            username: "alice".to_string(),
            global_name: None,
            bot: false,
        },
        content: "payload".to_string(),
        timestamp: String::new(),
        pinned: false,
        attachments,
        reactions: Vec::new(),
        message_type: 0,
    })
}

fn make_att(id: &str, filename: &str, size: u64, url: &str) -> Result<DiscordAttachment, String> {
    Ok(DiscordAttachment {
        id: Snowflake::parse(id).map_err(|e| e.to_string())?,
        filename: filename.to_string(),
        content_type: Some("image/png".to_string()),
        size,
        url: url.to_string(),
        proxy_url: None,
        width: None,
        height: None,
    })
}

#[test]
fn same_name_servers_stay_strictly_isolated_under_shared_harvest_base(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("same-name")?;
    let vault_a = make_vault(tmp.path(), "Community Hub", GUILD_A)?;
    let vault_b = make_vault(tmp.path(), "Community Hub", GUILD_B)?;

    assert_ne!(vault_a.harvest_folder_name, vault_b.harvest_folder_name);
    assert!(vault_a
        .harvest_folder_name
        .ends_with(&format!("_{GUILD_A}")));
    assert!(vault_b
        .harvest_folder_name
        .ends_with(&format!("_{GUILD_B}")));

    let root_a = harvester::resolve_locked_guild_root(&vault_a)?;
    let root_b = harvester::resolve_locked_guild_root(&vault_b)?;
    assert_ne!(root_a, root_b);

    let url_a = "https://cdn.discordapp.com/attachments/1/10/same.png";
    let url_b = "https://cdn.discordapp.com/attachments/2/20/same.png";
    let cdn = MockCdn::default();
    cdn.insert_ok(url_a, b"ALPHA");
    cdn.insert_ok(url_b, b"BETA!!");

    let channel_id = Snowflake::parse(CHANNEL_ID)?;
    let msg_a = make_msg(
        NOW_MS - 1_000,
        vec![make_att("100001", "same.png", 5, url_a)?],
    )?;
    let msg_b = make_msg(
        NOW_MS - 1_000,
        vec![make_att("200002", "same.png", 6, url_b)?],
    )?;

    let mut mgr = LeaseManager::new();
    let snap_a = mgr.open_lease(&vault_a, Zeroizing::new("tok-a".to_string()))?;
    let req_a = HarvestRequest {
        vault: &vault_a,
        channel_id: &channel_id,
        channel_name: Some("media"),
        messages: &[msg_a],
        expected_epoch: snap_a.lease_epoch,
        now_unix_ms: NOW_MS,
        allowed_attachment_ids: None,
    };
    let out_a = harvester::harvest_attachments(
        &cdn,
        mgr.active_lease()?,
        &req_a,
        &HarvesterConfig::default(),
        |_| {},
        || false,
    )?;
    assert_eq!(out_a.downloaded_count, 1);

    // Attempting to harvest vault_b under vault_a's lease must fail closed.
    let cross_req = HarvestRequest {
        vault: &vault_b,
        channel_id: &channel_id,
        channel_name: Some("media"),
        messages: std::slice::from_ref(&msg_b),
        expected_epoch: snap_a.lease_epoch,
        now_unix_ms: NOW_MS,
        allowed_attachment_ids: None,
    };
    let cross_err = harvester::harvest_attachments(
        &cdn,
        mgr.active_lease()?,
        &cross_req,
        &HarvesterConfig::default(),
        |_| {},
        || false,
    );
    assert!(matches!(
        cross_err,
        Err(HarvesterError::Firewall(
            FirewallViolation::ForeignGuild { .. }
        ))
    ));

    mgr.close_lease()?;

    let snap_b = mgr.open_lease(&vault_b, Zeroizing::new("tok-b".to_string()))?;
    let req_b = HarvestRequest {
        vault: &vault_b,
        channel_id: &channel_id,
        channel_name: Some("media"),
        messages: &[msg_b],
        expected_epoch: snap_b.lease_epoch,
        now_unix_ms: NOW_MS,
        allowed_attachment_ids: None,
    };
    let out_b = harvester::harvest_attachments(
        &cdn,
        mgr.active_lease()?,
        &req_b,
        &HarvesterConfig::default(),
        |_| {},
        || false,
    )?;
    assert_eq!(out_b.downloaded_count, 1);

    let man_a: HarvestManifest = harvester::load_manifest(&root_a, &vault_a)?;
    let man_b: HarvestManifest = harvester::load_manifest(&root_b, &vault_b)?;
    assert_eq!(man_a.guild_id.as_str(), GUILD_A);
    assert_eq!(man_b.guild_id.as_str(), GUILD_B);
    assert!(man_a.entries.contains_key("100001"));
    assert!(!man_a.entries.contains_key("200002"));
    assert!(man_b.entries.contains_key("200002"));
    assert!(!man_b.entries.contains_key("100001"));

    let entry_a = man_a.entries.get("100001").ok_or("missing entry A")?;
    let entry_b = man_b.entries.get("200002").ok_or("missing entry B")?;
    assert_eq!(fs::read(root_a.join(&entry_a.relative_path))?, b"ALPHA");
    assert_eq!(fs::read(root_b.join(&entry_b.relative_path))?, b"BETA!!");
    Ok(())
}

#[test]
fn phase1_fault_injected_transport_and_size_mismatch_abort_with_zero_deletes(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("barrier-abort")?;
    let vault = make_vault(tmp.path(), "Alpha", GUILD_A)?;
    let channel_id = Snowflake::parse(CHANNEL_ID)?;
    let confirm = purger::expected_confirmation_token(&vault.guild_id, "general");
    assert_eq!(confirm, "4821/#general");

    let mut mgr = LeaseManager::new();
    let snap = mgr.open_lease(&vault, Zeroizing::new("tok-a".to_string()))?;
    let lease = mgr.active_lease()?;

    // Fault 1: CDN 500 error during Phase 1 -> 0 DELETE/bulk-delete requests.
    let bad_url = "https://cdn.discordapp.com/attachments/1/2/broken.png";
    let cdn_fail = MockCdn::default();
    cdn_fail.insert_err(bad_url, "HTTP 500 Internal Server Error");

    let transport = SpyTransport::with_responses(vec![
        SpyTransport::channel_meta_response(CHANNEL_ID, GUILD_A, "general"),
        SpyTransport::channel_meta_response(CHANNEL_ID, GUILD_A, "general"),
        SpyTransport::channel_meta_response(CHANNEL_ID, GUILD_A, "general"),
    ]);
    let client = DiscordRestClient::new(
        transport.clone(),
        RecordingClock::new(),
        GovernorConfig::default(),
    )?;
    let msg1 = make_msg(
        NOW_MS - 1_000,
        vec![make_att("500001", "broken.png", 10, bad_url)?],
    )?;
    let msg2 = make_msg(NOW_MS - 2_000, Vec::new())?;
    let req = PurgeRequest {
        vault: &vault,
        channel_id: &channel_id,
        channel_name: "general",
        confirmation_token: &confirm,
        messages: &[msg1, msg2],
        expected_epoch: snap.lease_epoch,
        now_unix_ms: NOW_MS,
    };

    let mut phases = Vec::new();
    let err = purger::execute_two_phase_purge(
        &client,
        &cdn_fail,
        lease,
        &req,
        &PurgeConfig::default(),
        &PurgeControl::new(),
        |p| phases.push(p.phase),
    );
    assert!(matches!(
        err,
        Err(PurgerError::Phase1BarrierAborted {
            failed_count: 1,
            cancelled: false,
            ..
        })
    ));
    assert!(
        transport
            .requests()
            .iter()
            .all(|r| r.method == HttpMethod::Get),
        "expected 0 deletes on Phase 1 failure"
    );
    assert_eq!(phases.last().copied(), Some(PurgePhase::Aborted));

    // Fault 2: Byte-size mismatch during Phase 1 -> 0 DELETE/bulk-delete requests.
    let mismatch_url = "https://cdn.discordapp.com/attachments/1/2/short.png";
    let cdn_short = MockCdn::default();
    cdn_short.insert_ok(mismatch_url, b"abc");
    let msg_short = make_msg(
        NOW_MS - 1_000,
        vec![make_att("500002", "short.png", 99, mismatch_url)?],
    )?;
    let req_short = PurgeRequest {
        vault: &vault,
        channel_id: &channel_id,
        channel_name: "general",
        confirmation_token: &confirm,
        messages: &[msg_short],
        expected_epoch: snap.lease_epoch,
        now_unix_ms: NOW_MS,
    };
    let err2 = purger::execute_two_phase_purge(
        &client,
        &cdn_short,
        lease,
        &req_short,
        &PurgeConfig::default(),
        &PurgeControl::new(),
        |_| {},
    );
    assert!(matches!(
        err2,
        Err(PurgerError::Phase1BarrierAborted { .. })
    ));
    assert!(
        transport
            .requests()
            .iter()
            .all(|r| r.method == HttpMethod::Get),
        "expected 0 deletes on size mismatch"
    );

    // Fault 3: Pre-cancelled control during Phase 1 -> 0 DELETE/bulk-delete requests.
    let cancelled = PurgeControl::new();
    cancelled.cancel();
    let err3 = purger::execute_two_phase_purge(
        &client,
        &cdn_short,
        lease,
        &req_short,
        &PurgeConfig::default(),
        &cancelled,
        |_| {},
    );
    assert!(matches!(
        err3,
        Err(PurgerError::Phase1BarrierAborted {
            cancelled: true,
            ..
        })
    ));
    assert!(
        transport
            .requests()
            .iter()
            .all(|r| r.method == HttpMethod::Get),
        "expected 0 deletes on Phase 1 cancel"
    );
    Ok(())
}

#[test]
fn purger_blocks_foreign_guild_channel_before_archive_or_delete(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("foreign-guild-purge")?;
    let vault = make_vault(tmp.path(), "Alpha", GUILD_A)?;
    let channel_id = Snowflake::parse(CHANNEL_ID)?;
    let confirm = purger::expected_confirmation_token(&vault.guild_id, "general");

    let mut mgr = LeaseManager::new();
    let snap = mgr.open_lease(&vault, Zeroizing::new("tok-a".to_string()))?;

    let transport = SpyTransport::with_responses(vec![SpyTransport::channel_meta_response(
        CHANNEL_ID, GUILD_B, "general",
    )]);
    let client = DiscordRestClient::new(
        transport.clone(),
        RecordingClock::new(),
        GovernorConfig::default(),
    )?;
    let msg = make_msg(NOW_MS - 1_000, Vec::new())?;
    let req = PurgeRequest {
        vault: &vault,
        channel_id: &channel_id,
        channel_name: "general",
        confirmation_token: &confirm,
        messages: &[msg],
        expected_epoch: snap.lease_epoch,
        now_unix_ms: NOW_MS,
    };

    let err = purger::execute_two_phase_purge(
        &client,
        &MockCdn::default(),
        mgr.active_lease()?,
        &req,
        &PurgeConfig::default(),
        &PurgeControl::new(),
        |_| {},
    );
    assert!(matches!(
        err,
        Err(PurgerError::Pager(
            discord_admin_suite_lib::discord_core::snowflake::PagerError::Firewall(
                FirewallViolation::ForeignGuild { .. }
            )
        ))
    ));
    let sent = transport.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, HttpMethod::Get);
    Ok(())
}

#[test]
fn confirmation_guard_blocks_mismatch_before_archive_or_delete(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("confirm-guard")?;
    let vault = make_vault(tmp.path(), "Alpha", GUILD_A)?;
    let channel_id = Snowflake::parse(CHANNEL_ID)?;
    let mut mgr = LeaseManager::new();
    let snap = mgr.open_lease(&vault, Zeroizing::new("tok-a".to_string()))?;

    let transport = SpyTransport::with_responses(vec![
        SpyTransport::channel_meta_response(CHANNEL_ID, GUILD_A, "general"),
        SpyTransport::channel_meta_response(CHANNEL_ID, GUILD_A, "general"),
        SpyTransport::channel_meta_response(CHANNEL_ID, GUILD_A, "general"),
    ]);
    let client = DiscordRestClient::new(
        transport.clone(),
        RecordingClock::new(),
        GovernorConfig::default(),
    )?;
    let msg = make_msg(NOW_MS - 1_000, Vec::new())?;
    let req = PurgeRequest {
        vault: &vault,
        channel_id: &channel_id,
        channel_name: "general",
        confirmation_token: "9999/#general",
        messages: &[msg],
        expected_epoch: snap.lease_epoch,
        now_unix_ms: NOW_MS,
    };

    let err = purger::execute_two_phase_purge(
        &client,
        &MockCdn::default(),
        mgr.active_lease()?,
        &req,
        &PurgeConfig::default(),
        &PurgeControl::new(),
        |_| {},
    );
    assert!(matches!(err, Err(PurgerError::ConfirmationMismatch { .. })));
    assert!(transport.requests().is_empty());
    Ok(())
}

#[test]
fn purger_uses_bulk_delete_for_recent_and_throttled_single_for_old_messages(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDir::new("bulk-vs-single")?;
    let vault = make_vault(tmp.path(), "Alpha", GUILD_A)?;
    let channel_id = Snowflake::parse(CHANNEL_ID)?;
    let confirm = purger::expected_confirmation_token(&vault.guild_id, "#general");

    let mut mgr = LeaseManager::new();
    let snap = mgr.open_lease(&vault, Zeroizing::new("tok-a".to_string()))?;

    let att_url = "https://cdn.discordapp.com/attachments/1/2/ok.png";
    let cdn = MockCdn::default();
    cdn.insert_ok(att_url, b"OKDATA");

    // 3 recent (<14d) messages with bulk_batch_size = 2 -> 1 bulk batch of 2 + 1 deferred single
    let r1 = make_msg(
        NOW_MS - 1_000,
        vec![make_att("600001", "ok.png", 6, att_url)?],
    )?;
    let r2 = make_msg(NOW_MS - 2_000, Vec::new())?;
    let r3 = make_msg(NOW_MS - 3_000, Vec::new())?;
    // 2 old (>=14d) messages -> 2 throttled single deletes
    let o1 = make_msg(NOW_MS - FOURTEEN_DAYS_MS - 1_000, Vec::new())?;
    let o2 = make_msg(NOW_MS - FOURTEEN_DAYS_MS - 2_000, Vec::new())?;

    let clock = RecordingClock::new();
    let transport = SpyTransport::with_responses(vec![
        SpyTransport::channel_meta_response(CHANNEL_ID, GUILD_A, "general"),
        HttpResponse {
            status: 204,
            headers: Vec::new(),
            body: String::new(),
        },
        HttpResponse {
            status: 204,
            headers: Vec::new(),
            body: String::new(),
        },
        HttpResponse {
            status: 204,
            headers: Vec::new(),
            body: String::new(),
        },
        HttpResponse {
            status: 204,
            headers: Vec::new(),
            body: String::new(),
        },
    ]);
    let client =
        DiscordRestClient::new(transport.clone(), clock.clone(), GovernorConfig::default())?;

    let config = PurgeConfig {
        backup_before_purge: true,
        dry_run: false,
        bulk_batch_size: 2,
        single_delete_delay: Duration::from_millis(250),
        audit_log_reason: Some("retention cleanup".to_string()),
        ..PurgeConfig::default()
    };

    let req = PurgeRequest {
        vault: &vault,
        channel_id: &channel_id,
        channel_name: "general",
        confirmation_token: &confirm,
        messages: &[r1, r2, r3, o1, o2],
        expected_epoch: snap.lease_epoch,
        now_unix_ms: NOW_MS,
    };

    let mut progress_events = Vec::new();
    let outcome = purger::execute_two_phase_purge(
        &client,
        &cdn,
        mgr.active_lease()?,
        &req,
        &config,
        &PurgeControl::new(),
        |p| progress_events.push(p.clone()),
    )?;

    assert!(outcome.phase1_completed);
    assert!(!outcome.phase1_aborted);
    assert_eq!(outcome.archived_count, 1);
    assert_eq!(outcome.deleted_count, 5);
    assert_eq!(outcome.bulk_deleted_count, 2);
    assert_eq!(outcome.single_deleted_count, 3);
    assert_eq!(outcome.failed_count, 0);

    let sent = transport.requests();
    assert_eq!(sent.len(), 5);
    assert_eq!(sent[0].method, HttpMethod::Get);
    assert!(sent[0].url.ends_with(&format!("/channels/{CHANNEL_ID}")));
    assert_eq!(sent[1].method, HttpMethod::Post);
    assert!(sent[1]
        .url
        .ends_with(&format!("/channels/{CHANNEL_ID}/messages/bulk-delete")));
    let bulk_body = sent[1].body.as_deref().ok_or("missing bulk body")?;
    let parsed: serde_json::Value = serde_json::from_str(bulk_body)?;
    let ids = parsed["messages"]
        .as_array()
        .ok_or("missing messages array")?;
    assert_eq!(ids.len(), 2);
    assert!(
        ids.iter().all(|v| v.is_string()),
        "Snowflakes must be decimal strings"
    );

    for single_req in &sent[2..] {
        assert_eq!(single_req.method, HttpMethod::Delete);
        assert!(single_req
            .url
            .contains(&format!("/channels/{CHANNEL_ID}/messages/")));
    }

    // 3 single deletes -> 2 throttle sleeps of 250ms between them.
    assert_eq!(
        clock.sleeps(),
        vec![Duration::from_millis(250), Duration::from_millis(250)]
    );

    // Every emitted progress event must be fenced by (lease_epoch, guild_id).
    assert!(progress_events
        .iter()
        .all(|p| { p.lease_epoch == snap.lease_epoch && p.guild_id.as_str() == GUILD_A }));

    // Verify snake_case JSON and decimal string Snowflakes on serialized outcome.
    let outcome_json = serde_json::to_value(&outcome)?;
    assert!(outcome_json["guild_id"].is_string());
    assert!(outcome_json["channel_id"].is_string());
    assert_eq!(outcome_json["bulk_deleted_count"], 2);
    assert_eq!(outcome_json["single_deleted_count"], 3);
    Ok(())
}
