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
