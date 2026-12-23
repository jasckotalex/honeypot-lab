#!/usr/bin/env python3
"""
Разбор журнала Cowrie (cowrie.json) на сессии.

Что делает:
  1. Читает журнал: одна строка = одно событие в формате JSON.
  2. Группирует события по полю "session" (одна сессия = одно подключение).
  3. Для каждой сессии собирает краткую сводку и ставит категорию по простым правилам.
  4. Печатает общую статистику и пишет сводки в файл JSONL.

Приватность: пароли входа в сводку не попадают (только счётчик попыток).
В адресе источника и в тексте команд IPv4 маскируется (последний октет -> x), SSH-ключи и
пароли в командах смены пароля вырезаются. Это фильтр по шаблонам, а не гарантия,
поэтому файл сводок не публикуется.

Запуск:
  python scripts/parse_sessions.py путь/к/cowrie.json.gz [-o summaries.jsonl]
"""
import argparse
import gzip
import json
import re
import sys
from collections import Counter, defaultdict


def mask_ip(ip: str) -> str:
    parts = (ip or "").split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["x"])
    return "ipv6/неизвестно"


def sanitize(cmd: str) -> str:
    """Убирает из текста команды адреса, ключи и пароли перед записью в сводку."""
    if re.search(r"chpasswd|passwd", cmd):
        return "<команда смены пароля скрыта>"
    cmd = re.sub(r"AAAA[A-Za-z0-9+/=]{20,}", "<KEY>", cmd)
    return re.sub(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b", r"\1.x", cmd)


def categorize(s: dict) -> str:
    """Правила идут от самых точных к самым общим."""
    cmds = " ; ".join(s["commands"]).lower()
    if re.search(r"tdata|ttygsm|smsd\.|/var/spool/sms|qmux", cmds):
        return "credential_theft"              # поиск чужих данных (Telegram, SMS), T1005
    if "authorized_keys" in cmds or "ssh-rsa" in cmds:
        return "persistence_ssh_key"          # закрепление ключом, T1098.004
    if re.search(r"\b(wget|curl|tftp|ftpget)\b", cmds):
        return "malware_deployment"            # загрузка нагрузки, T1105
    if ("> filter" in cmds or "_filter_find_utility" in cmds
            or "===shell_behavior===" in cmds or "_small_math" in cmds):
        return "honeypot_detection"            # проверка на приманку, T1497
    if s["tcpip_requests"]:
        return "proxy_abuse"                   # использование как прокси, T1090
    if "scp -t" in cmds or (s["files"] and not s["commands"]):
        return "file_drop"                     # загрузка файлов, T1105
    if s["commands"]:
        recon_only = all(re.match(r"^\s*(/bin/\./)?(uname|whoami|id|uptime|cat /proc|lscpu|nproc|free|ls|echo|w|last|top|ifconfig|ps|/ip)\b", c.lower()) for c in s["commands"] if c.strip())
        return "recon" if recon_only else "other_commands"   # разведка, T1082
    if s["logins_success"] or s["logins_failed"]:
        return "credential_check"              # только проверка логина, T1110
    return "scan_only"                         # подключился и ушёл


MITRE = {
    "credential_theft": ["T1005"],
    "credential_check": ["T1110"],
    "recon": ["T1110", "T1082"],
    "honeypot_detection": ["T1497", "T1082"],
    "proxy_abuse": ["T1090"],
    "persistence_ssh_key": ["T1098.004"],
    "malware_deployment": ["T1105"],
    "file_drop": ["T1105"],
}


def load_sessions(path):
    """Читает журнал (.json или .gz) и группирует события по сессиям."""
    sessions = defaultdict(lambda: {
        "start": None, "src": "", "hassh": "", "client": "", "duration": None,
        "logins_success": 0, "logins_failed": 0, "usernames": set(),
        "commands": [], "tcpip_requests": [], "files": [],
    })
    bad = 0
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            sid = e.get("session")
            if not sid:
                continue
            s = sessions[sid]
            ev = e.get("eventid", "")
            if ev == "cowrie.session.connect":
                s["start"] = e.get("timestamp")
                s["src"] = mask_ip(e.get("src_ip", ""))
            elif ev == "cowrie.client.version":
                s["client"] = e.get("version", "")
            elif ev == "cowrie.client.kex":
                s["hassh"] = e.get("hassh", "")
            elif ev == "cowrie.login.success":
                s["logins_success"] += 1
                s["usernames"].add(e.get("username", ""))
            elif ev == "cowrie.login.failed":
                s["logins_failed"] += 1
                s["usernames"].add(e.get("username", ""))
            elif ev == "cowrie.command.input":
                s["commands"].append(e.get("input", ""))
            elif ev == "cowrie.direct-tcpip.request":
                s["tcpip_requests"].append(e.get("dst_port"))
            elif ev in ("cowrie.session.file_download", "cowrie.session.file_upload"):
                s["files"].append(e.get("shasum", ""))
            elif ev == "cowrie.session.closed":
                s["duration"] = e.get("duration")
    return sessions, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("-o", "--out", default="summaries.jsonl")
    args = ap.parse_args()

    sessions, bad = load_sessions(args.log)

    out = []
    for sid, s in sessions.items():
        if not s["start"]:
            continue
        cat = categorize(s)
        out.append({
            "session": sid,
            "start": s["start"],
            "src_net": s["src"],
            "client": s["client"],
            "hassh": s["hassh"],
            "duration_s": s["duration"],
            "logins_success": s["logins_success"],
            "logins_failed": s["logins_failed"],
            "usernames": sorted(s["usernames"])[:5],
            "commands_count": len(s["commands"]),
            "commands_preview": [sanitize(c)[:120] for c in s["commands"][:5]],
            "tcpip_ports": sorted(set(p for p in s["tcpip_requests"] if p)),
            "files_sha256": sorted(set(s["files"])),
            "category": cat,
            "attack_techniques": MITRE.get(cat, []),
        })

    with open(args.out, "w", encoding="utf-8") as f:
        for r in out:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    total = len(out)
    print(f"Сессий: {total} (битых строк пропущено: {bad})")
    print("\nКатегории:")
    for k, v in Counter(r["category"] for r in out).most_common():
        print(f"  {v:5d}  {100*v/total:5.1f}%  {k}")
    print("\nТоп источников (подсеть /24):")
    for k, v in Counter(r["src_net"] for r in out).most_common(5):
        print(f"  {v:5d}  {k}")
    print("\nТоп отпечатков клиента (HASSH):")
    for k, v in Counter(r["hassh"] for r in out).most_common(5):
        print(f"  {v:5d}  {k}")
    print("\nПорты, которые просили прокинуть:")
    pc = Counter(p for r in out for p in r["tcpip_ports"])
    for k, v in pc.most_common(5):
        print(f"  {v:5d}  {k}")
    durs = sorted(r["duration_s"] for r in out if r["duration_s"] is not None)
    if durs:
        print(f"\nДлительность сессии, сек: медиана {durs[len(durs)//2]:.1f}, макс {durs[-1]:.1f}")
    print(f"\nСводки записаны в {args.out} (без паролей и полных IP).")


if __name__ == "__main__":
    sys.exit(main())
