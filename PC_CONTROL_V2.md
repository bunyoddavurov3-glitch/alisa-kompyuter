# PC Control v2 — ishlab chiqish branch'i

Legacy Alisa API is unchanged by default. PC_CONTROL_ENABLED=1 explicitly enables the isolated /pc/ API, scheduler, Telegram webhook and dashboard. This is a development increment, not a production-ready release.

## Railway
One process / one replica; mount persistent volume at /data before enabling.
Variables (do not commit values): PC_CONTROL_ENABLED, PC_CONTROL_DB=/data/pc-control.sqlite3, AGENT_SECRET (existing), TELEGRAM_BOT_TOKEN, TELEGRAM_ALLOWED_IDS (comma-separated numeric IDs), TELEGRAM_WEBHOOK_SECRET, PC_PUBLIC_URL, YANDEX_IOT_TOKEN, SHARED_PLUG_ID, PC_WAKE_PLUG_ID.
The incoming legacy Alisa OAuth keys are not a Yandex Smart Home consumer OAuth token. Create consumer access with iot:view and iot:control separately.
Never configure PC_WAKE_PLUG_ID equal to SHARED_PLUG_ID. The current shared outlet affects the monitor and other devices; PC wake stays disabled until dedicated outlet is configured. Plug actions are explicit and confirmed. Router ports are not needed.

## Status
- Authenticated Telegram Mini App endpoint: /pc/
- Telegram webhook endpoint: /pc/telegram, register with secret_token only after configuration.
- Agent v2 POST /pc/agent/poll with X-Agent-Token and JSON boot_id, telemetry, optional ack. Legacy GET /agent/poll remains for legacy Alisa. Agent v2 implementation and bridging legacy queue still required.
- SQLite one-shot scheduling, cancel, no replay of missed or uncertain jobs; dispatched does not mean physically executed. Repeating schedules, notifications, safe cleanup and complete telemetry are pending.
- Do not deploy/enable until Windows agent, OAuth security review and mock tests have passed. Existing OAuth authorization route needs account-owner verification and redirect URI allowlist before new production cutover.
- Run: python -m unittest discover -s tests -v

## Update
Existing Railway names BOT_TOKEN, ADMIN_ID, SMART_HOME_API accepted. SMART_HOME_API must be an OAuth access token (iot:view, iot:control). Shared outlet is NEVER cycled by pc_on; even a dedicated plug is only turned on if currently off. For wake with a dedicated outlet, turn that outlet off only after verified shutdown; do not infer shutdown from lack of heartbeat. Optional TELEGRAM_AUTO_SETUP=1 registers webhook and menu on startup; leave 0 until token verified and rollout authorized. Mini App /pc/ offers Yandex device ID discovery. One-shot, daily, weekdays (Tashkent), weekly schedules supported; repeating jobs stop on failed execution to avoid unsafe retries. Bot /off yes and /restart yes require local 30s confirmation window in Agent v2. Optimization currently read-only. No automatic cleanup or process termination.
## Production hardening
New Alisa OAuth linking is disabled until a strong OAUTH_LINK_PIN is configured. Existing signed tokens continue with unchanged signing key. Only the official Yandex redirect URI is allowed. PC wake never cycles AC. Existing Agent v2 supports both polling endpoints. Monitoring notifications: sustained high RAM/CPU, low disk/battery, temperature only when supported; no automatic cleanup or process termination. Alert cooldown one hour per process instance. Telegram webhook setup is opt-in; never point an unrelated bot to this service. /pc/ready exposes only boolean readiness indicators.
Telegram startup checks existing webhook and refuses to overwrite an unrelated webhook. Authenticated status includes integration results, never token values. Public /pc/ready is a generic health probe. Run single Gunicorn worker with multiple threads, and pre-deploy unittest gate.
## Smart Auto (protocol 3)
Mode persists in SQLite. Auto uses 5 minutes active, then ECO until 15 minutes since last activity, then standby. Manual modes do not change automatically. Unified long poll delivers both legacy Alisa and PC commands, old Agent v2 endpoints remain compatible. Heartbeat wait is at most 25 seconds in ECO/standby and 2 seconds in active. Telemetry interval target: 2/30/60 seconds; data is sampled between polls, not exactly on a fixed wall-clock interval. 75-second online threshold for v3. Offline/reconnect notifications after sustained transition. Backoff on network failure. No changes to power protection, schedules or shared plug behavior.
The Agent v3 files are included in windows_agent/. Existing installations use update.ps1 from the extracted update package, retaining the existing config.json and task PCControlAgentV2. Client requests may shorten the long-poll wait until the next telemetry sample is due. Process list cached 60 seconds, disks 300 seconds. Windows runtime validation remains separate from Linux server tests.
## Media v3.1
Explicit play/pause require Agent 3.1. Media controls use the current Windows GSMTC session when supported; keyboard fallback is unverified, never reported completed. Audio actions read back endpoint state. Telegram /play /pause /toggle /stop /next /prev /mute /unmute /volume /volup /voldown /media. Alisa pause boolean maps to explicit play or pause. Smart Auto and plug safety unchanged.