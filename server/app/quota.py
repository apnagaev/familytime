"""Учёт запросов к Яндекс Локатору по ключам.

У ключа лимит (по умолчанию 100 запросов в сутки, сутки — с полуночи по Москве). FamilyTime
считает каждый запрос по каждому ключу и выбирает наименее израсходованный ключ; ключ,
который Яндекс отклонил (403/429) или который выбрал лимит, до конца суток не используется.
"""
from __future__ import annotations

import hashlib
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo


def key_id(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def key_label(key: str) -> str:
    return f"{key[:4]}…{key[-4:]}" if len(key) > 10 else "…" + key[-2:]


def day_tz(cfg) -> ZoneInfo:
    try:
        return ZoneInfo(cfg.locator_day_tz)
    except Exception:  # noqa: BLE001
        return ZoneInfo("Europe/Moscow")


def quota_day(cfg, now: datetime | None = None) -> date:
    return (now or datetime.now(timezone.utc)).astimezone(day_tz(cfg)).date()


async def usage_today(conn, cfg, now: datetime | None = None) -> dict[str, dict]:
    day = quota_day(cfg, now)
    rows = await conn.fetch("SELECT * FROM ft_locator_usage WHERE day = $1", day)
    return {r["key_id"]: dict(r) for r in rows}


async def pick_keys(conn, cfg) -> list[str]:
    """Ключи по возрастанию расхода за сутки; исчерпанные и отклонённые — пропускаются."""
    keys = list(dict.fromkeys(cfg.yandex_locator_keys))
    if conn is None:
        return keys
    used = await usage_today(conn, cfg)
    out = []
    for k in keys:
        u = used.get(key_id(k)) or {}
        if u.get("rejected") or u.get("requests", 0) >= cfg.locator_daily_limit:
            continue
        out.append((u.get("requests", 0), k))
    return [k for _, k in sorted(out, key=lambda x: x[0])]


async def count(conn, cfg, key: str, kind: str, status: str) -> None:
    """kind: wifi | ip; status: found | empty | rejected | error."""
    if conn is None:
        return
    now = datetime.now(timezone.utc)
    await conn.execute(
        f"""INSERT INTO ft_locator_usage (key_id, day, label, requests, {kind}, found, rejected,
                                          errors, last_at)
            VALUES ($1, $2, $3, 1, 1, $4, $5, $6, $7)
            ON CONFLICT (key_id, day) DO UPDATE SET requests = ft_locator_usage.requests + 1,
              {kind} = ft_locator_usage.{kind} + 1,
              found = ft_locator_usage.found + EXCLUDED.found,
              rejected = ft_locator_usage.rejected + EXCLUDED.rejected,
              errors = ft_locator_usage.errors + EXCLUDED.errors,
              label = EXCLUDED.label, last_at = EXCLUDED.last_at""",
        key_id(key), quota_day(cfg, now), key_label(key), int(status == "found"),
        int(status == "rejected"), int(status == "error"), now)


async def stats(conn, cfg, days: int = 7) -> dict:
    """Для страницы настроек: по каждому ключу из конфигурации — сегодня и за days суток."""
    today = quota_day(cfg)
    rows = await conn.fetch("SELECT * FROM ft_locator_usage WHERE day > $1 ORDER BY day",
                            today - timedelta(days=days))
    by = {}
    for r in rows:
        by.setdefault(r["key_id"], {})[r["day"]] = dict(r)
    keys = []
    for k in dict.fromkeys(cfg.yandex_locator_keys):
        hist = by.get(key_id(k), {})
        t = hist.get(today, {})
        keys.append({"label": key_label(k), "today": t,
                     "left": max(cfg.locator_daily_limit - int(t.get("requests", 0)), 0),
                     "history": [(today - timedelta(days=i), int(hist.get(today - timedelta(days=i), {})
                                                                .get("requests", 0)))
                                 for i in range(days - 1, -1, -1)]})
    oldest = await conn.fetchval("SELECT min(fetched_at) FROM ft_geoip")
    cached = await conn.fetchval("SELECT count(*) FROM ft_geoip")
    return {"rows": keys, "limit": cfg.locator_daily_limit, "oldest": oldest, "cached": cached}
