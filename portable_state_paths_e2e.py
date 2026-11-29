"""Smoke test: every state/config/db path of the portable package stays in a temp dir.

Runs the packaged embed Python (re-execs itself into it) and exercises the write
paths that a normal launch hits, then asserts nothing landed in the user's real
`~/.local/share/aureon` tree:

  * simplex setup        -> <db_prefix>_agent.db / _chat.db      (plaintext SQLite)
  * db password          -> <db_prefix>.key + SQLCipher migration of those DBs
  * db unlock            -> wrong password rejected, real password reopens them
  * 2FA unlock gate      -> <db_prefix>.totp(.enabled); password alone is rejected,
                            and disabling 2FA returns the gate to password-only
  * identity Ed25519     -> identity_ed25519.{key,pub,owner} beside the db prefix;
                            a pair owned by another instance must be refused
  * contact pubkeys      -> integrity_pubkeys.json beside the db prefix
  * settings files       -> open_api.json, group_agent.key, seats, seat secrets,
                            room policy, tasks, pack_exports/*.zip, download_dir.txt
  * simplex_files         -> simplex_files_root/{downloads,tmp} created at runtime boot
  * password change       -> key file rewritten; old password rejected (no rekey yet)
  * two instances        -> separate DBs, identity keys, owner files and trust
                            roots, each in its own SECUREDM_DATA_DIR; a password
                            on alpha leaves bravo plaintext and its key useless
  * CHATROOM_STATE=0     -> relay persistence switched off (negative case)

Usage (any Python; it switches to the package's own interpreter):
    python portable_state_paths_e2e.py                 # package = dist/securedm-win
    python portable_state_paths_e2e.py --package <dir>
    python portable_state_paths_e2e.py --keep          # keep temp dir for inspection

Exit code 0 = all paths verified inside the temp dir.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent
DEFAULT_PACKAGE = REPO / "dist" / "securedm-win"


def _reexec_in_package(pkg: Path) -> None:
    """Run ourselves under the packaged embed Python so we import its deps only."""
    py = pkg / "runtime" / "python" / "python.exe"
    if not py.is_file():
        sys.exit(f"FAIL: packaged python not found: {py}")
    if Path(sys.executable).resolve() == py.resolve():
        return
    os.environ["PYTHONNOUSERSITE"] = "1"
    os.execv(str(py), [str(py), str(Path(__file__).resolve()), *sys.argv[1:]])


class Results:
    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []

    def add(self, what: str, ok: bool, detail: str = "") -> None:
        self.rows.append((what, ok, detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {what}" + (f" - {detail}" if detail else ""))

    @property
    def failed(self) -> int:
        return sum(1 for _, ok, _ in self.rows if not ok)

    def report(self) -> int:
        total = len(self.rows)
        bad = self.failed
        print(f"\n{total - bad}/{total} checks passed")
        if bad:
            print("FAILED checks:")
            for what, ok, detail in self.rows:
                if not ok:
                    print(f"  - {what}: {detail}")
            return 1
        return 0


def _snapshot(root: Path) -> dict[str, tuple[float, int]]:
    if not root.exists():
        return {}
    out: dict[str, tuple[float, int]] = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = p.stat()
            except OSError:
                continue
            out[str(p)] = (st.st_mtime, st.st_size)
    return out


def _diff(before: dict[str, tuple[float, int]], after: dict[str, tuple[float, int]]) -> list[str]:
    changed = [p for p in after if p not in before or after[p] != before[p]]
    return sorted(changed)[:10]


def _password_section(web, db_prefix: Path, dbs: list[Path], res: Results) -> None:
    """Chat-history password: key file, SQLCipher migration, unlock, 2FA gate.

    Runs unconditionally: if the key file or the DBs are missing the unlock and
    2FA checks below fail loudly instead of silently disappearing.
    """
    import simplex_totp as stotp  # noqa: PLC0415

    pw = web.api_db_set_password("smoke-pass-1234")
    key_file = db_prefix.parent / (db_prefix.name + ".key")
    res.add("api_db_set_password ok", bool(pw.get("ok")), str(pw.get("diagnosable") or pw.get("error")))
    res.add("db key file in temp prefix", key_file.is_file(), str(key_file))
    migrated = (pw.get("output") or {}).get("migrated") or []
    res.add(
        "plaintext DBs migrated",
        len(dbs) >= 2 and len(migrated) == len(dbs),
        f"migrated={migrated}",
    )

    key_hex = key_file.read_text(encoding="utf-8").strip().split(":")[-1] if key_file.is_file() else ""
    for db in dbs:
        plain_ok = _sqlite_plain_reads(db)
        enc_ok, detail = _sqlcipher_reads(db, key_hex)
        res.add(f"{db.name}: plaintext unreadable", not plain_ok, "still readable as plaintext" if plain_ok else "ok")
        res.add(f"{db.name}: SQLCipher readable with key", enc_ok, detail)
    if key_file.is_file():
        print(f"       key file mode: {oct(key_file.stat().st_mode & 0o777)} (Windows ACLs, not POSIX)")

    bad = web.api_db_unlock("definitely-wrong")
    res.add(
        "api_db_unlock rejects wrong password",
        not bad.get("ok") and bad.get("error") == "口令错误",
        str(bad.get("error") or bad.get("output")),
    )
    unlock = web.api_db_unlock("smoke-pass-1234")
    rt = web._rt()
    res.add(
        "api_db_unlock reopens encrypted DBs",
        bool(unlock.get("ok"))
        and bool(getattr(rt, "_thread", None) and rt._thread.is_alive())
        and getattr(rt, "_db_key", None) == key_hex,
        str(unlock.get("diagnosable") or unlock.get("error") or ""),
    )
    leftovers = sorted(
        p.name for p in db_prefix.parent.glob(db_prefix.name + "_*.db*")
        if p.suffix == ".enc" or ".pre-encrypt-" in p.name
    )
    res.add("no plaintext backup/半成品 left behind", not leftovers, str(leftovers))

    # 2FA (TOTP) branch of the unlock gate: password alone is no longer enough
    setup2fa = web.api_2fa_setup()
    secret = (setup2fa.get("output") or {}).get("secret") or ""
    totp_secret_p = web._totp_secret_path()
    totp_enabled_p = web._totp_enabled_path()
    res.add("api_2fa_setup ok", bool(setup2fa.get("ok")) and bool(secret), "secret not printed")
    res.add(
        "totp secret file beside db prefix",
        totp_secret_p.parent == db_prefix.parent and totp_secret_p.is_file(),
        str(totp_secret_p),
    )
    good = stotp.totp_code(secret) if secret else ""
    enabled = web.api_2fa_enable(good)
    res.add(
        "api_2fa_enable ok (code accepted)",
        bool(enabled.get("ok")) and totp_enabled_p.is_file(),
        str(totp_enabled_p),
    )
    no_code = web.api_db_unlock("smoke-pass-1234")
    res.add(
        "unlock needs TOTP when 2FA is on",
        not no_code.get("ok") and no_code.get("error") == "需要动态码",
        str(no_code.get("error")),
    )
    bad_2fa = web.api_db_unlock("smoke-pass-1234", f"{(int(good or 0) + 1) % 1000000:06d}")
    res.add(
        "unlock rejects wrong TOTP",
        not bad_2fa.get("ok") and bad_2fa.get("error") == "动态码错误",
        str(bad_2fa.get("error")),
    )
    ok_2fa = web.api_db_unlock("smoke-pass-1234", good)
    rt2 = web._rt()
    res.add(
        "unlock succeeds with password + TOTP",
        bool(ok_2fa.get("ok")) and bool(getattr(rt2, "_thread", None) and rt2._thread.is_alive()),
        str(ok_2fa.get("diagnosable") or ok_2fa.get("error") or ""),
    )

    # negative: turning 2FA off drops the gate back to password-only
    off = web.api_2fa_disable(good)
    after_2fa = web.api_2fa_status()["output"]
    res.add(
        "api_2fa_disable removes TOTP files",
        bool(off.get("ok"))
        and not totp_secret_p.exists()
        and not totp_enabled_p.exists()
        and not after_2fa.get("totp_enabled"),
        f"enabled={after_2fa.get('totp_enabled')} secret_exists={totp_secret_p.exists()}",
    )
    unlock_after_off = web.api_db_unlock("smoke-pass-1234")
    rt3 = web._rt()
    res.add(
        "unlock back to password-only after 2FA off",
        bool(unlock_after_off.get("ok"))
        and bool(getattr(rt3, "_thread", None) and rt3._thread.is_alive()),
        str(unlock_after_off.get("error") or unlock_after_off.get("diagnosable") or ""),
    )

    # password change: key file rewritten in place; the DBs are NOT rekeyed (known gap)
    old_key_hex = key_hex
    wrong_old = web.api_db_change_password("not-the-old-one", "smoke-pass-5678")
    res.add(
        "db_change_password rejects wrong old password",
        not wrong_old.get("ok") and wrong_old.get("error") == "旧口令错误",
        str(wrong_old.get("error")),
    )
    short_new = web.api_db_change_password("smoke-pass-1234", "abc")
    res.add(
        "db_change_password rejects short new password",
        not short_new.get("ok") and short_new.get("error") == "新口令太短",
        str(short_new.get("error")),
    )
    changed = web.api_db_change_password("smoke-pass-1234", "smoke-pass-5678")
    new_salt, new_key_hex = (
        key_file.read_text(encoding="utf-8").strip().split(":") if key_file.is_file() else ("", "")
    )
    res.add(
        "db_change_password rewrites key file in temp",
        bool(changed.get("ok")) and new_key_hex and new_key_hex != old_key_hex,
        f"{new_key_hex[:8]}… vs old {old_key_hex[:8]}…",
    )
    derived = (
        hashlib.scrypt(b"smoke-pass-5678", salt=bytes.fromhex(new_salt), n=16384, r=8, p=1, dklen=32).hex()
        if new_salt
        else ""
    )
    res.add(
        "new password derives the stored key",
        bool(derived) and derived == new_key_hex,
        "scrypt(new) == key file" if derived == new_key_hex else "mismatch",
    )
    stale = web.api_db_unlock("smoke-pass-1234")
    res.add(
        "old password rejected after change",
        not stale.get("ok") and stale.get("error") == "口令错误",
        str(stale.get("error")),
    )
    old_opens, _ = _sqlcipher_reads(dbs[0], old_key_hex) if dbs else (False, "")
    new_opens, _ = _sqlcipher_reads(dbs[0], new_key_hex) if dbs and new_key_hex else (False, "")
    res.add(
        "password change does not rekey the DBs (known gap)",
        old_opens and not new_opens,
        f"old_key_opens={old_opens} new_key_opens={new_opens}",
    )


def _prepare_data_dir(pkg: Path, data: Path, instance: str) -> tuple[dict[str, str], Path]:
    """Lay out one instance's data dir and return (env, db_prefix) as start.cmd would."""
    data.mkdir(parents=True, exist_ok=True)
    db_prefix = data / "securedm-db" / instance
    token = data / "l4_token"
    if not token.is_file():
        token.write_text(instance + "-" + os.urandom(8).hex(), encoding="utf-8")
    net = data / "securedm_network.json"
    if not net.is_file():
        # Unreachable loopback SMP: create the local profile without touching a real server.
        net.write_text(
            json.dumps({"smp_server": "smp://127.0.0.1:1", "xftp_server": "", "socks_proxy": "",
                        "chatroom_public_host": "", "ws_signal_public_host": ""}),
            encoding="utf-8",
        )
    env = {
        "SECUREDM_DATA_DIR": str(data),
        "SECUREDM_INSTANCE": instance,
        "SECUREDM_OPEN_API_FILE": str(data / "securedm_open_api.json"),
        "SECUREDM_NOTIFY_FILE": str(data / "securedm_notify.json"),
        "SECUREDM_NETWORK_FILE": str(net),
        "SECUREDM_PREFS_FILE": str(data / "securedm_prefs.json"),
        "SECUREDM_GROUP_AGENT_KEY_FILE": str(data / "securedm_group_agent.key"),
        "SECUREDM_SEATS_FILE": str(data / "securedm_seats.json"),
        "SECUREDM_SEAT_SECRETS_FILE": str(data / "securedm_seat_secrets.json"),
        "SECUREDM_ROOM_POLICY_FILE": str(data / "securedm_room_policy.json"),
        "SECUREDM_TASKS_FILE": str(data / "securedm_tasks.json"),
        "SECUREDM_PACK_EXPORTS_DIR": str(data / "pack_exports"),
        "SECUREDM_INTEGRITY_TRUST_FILE": str(data / "simplex" / "integrity_trust.json"),
        "CHATROOM_STATE": str(data / f"chatroom_state_{instance}.json"),
        "VOICE_BILLING_PATH": str(data / "voice_billing.json"),
        "VOICE_BILLING_AUDIT": str(data / "voice_billing_audit.jsonl"),
        "DM_DB_PREFIX": str(db_prefix),
        "SECUREDM_TOKEN_FILE": str(token),
        "TOKEN_FILE": str(token),
        "SIMPLEX_LIBS_DIR": str(pkg / "libs"),
        "PYTHONPATH": f"{pkg / 'vendor'}{os.pathsep}{pkg}",
        "PYTHONNOUSERSITE": "1",
        "PATH": f"{pkg / 'libs'}{os.pathsep}{pkg / 'runtime' / 'python'}{os.pathsep}{os.environ.get('PATH', '')}",
        "DM_HOST": "127.0.0.1",
        "DM_IDENTITY": instance,
        "SECUREDM_HOSTED": "0",
        "SECUREDM_ALLOW_FILES": "1",
        "SECUREDM_KILL_BACKEND": "0",
    }
    return env, db_prefix


def _worker(pkg: Path, data: Path, instance: str, out: Path, password: str = "-") -> int:
    """One isolated instance in its own process: profile, identity keys, trust root.

    password="-" leaves the DBs plaintext; anything else sets the chat-history
    password (and therefore migrates) in that instance only.
    """
    env, db_prefix = _prepare_data_dir(pkg, data, instance)
    os.environ.update(env)
    for p in (str(pkg), str(pkg / "vendor")):
        if p not in sys.path:
            sys.path.insert(0, p)
    import securedm_web as web  # noqa: PLC0415
    import simplex_integrity as si  # noqa: PLC0415

    setup = web.api_setup(instance)
    rt = web._rt()
    try:
        ident = si._load_or_create_identity(rt)
        key_p, pub_p = si._identity_key_paths(rt)
        si._set_trust_key(4242, "ab" * 32, f"own-{instance}")
        dbs = sorted(db_prefix.parent.glob(db_prefix.name + "_*.db"))
        payload = {
            "ok": bool(setup.get("ok")),
            "instance": instance,
            "data_dir": str(data),
            "db_prefix": str(db_prefix),
            "db_files": [p.name for p in dbs],
            "db_bytes": {p.name: p.stat().st_size for p in dbs},
            "identity_key_sha": hashlib.sha256(key_p.read_bytes()).hexdigest()[:16],
            "identity_pub_sha": hashlib.sha256(pub_p.read_bytes()).hexdigest()[:16],
            "identity_fingerprint": si._identity_fingerprint(rt),
            "identity_pub": ident.public_key().public_bytes_raw().hex()[:16],
            "owner": si._identity_owner_path(rt).read_text(encoding="utf-8").strip(),
            "trust_file": str(si._TRUST_FILE),
            "trust": si._load_trust(),
            "plain_readable": {p.name: _sqlite_plain_reads(p) for p in dbs},
            "key_file": None,
            "key_sha": None,
            "migrated": [],
        }
        if password and password != "-":
            pw = web.api_db_set_password(password)
            key_file = Path(str(db_prefix) + ".key")
            payload["key_file"] = str(key_file) if key_file.is_file() else None
            payload["key_sha"] = (
                hashlib.sha256(key_file.read_bytes()).hexdigest()[:16] if key_file.is_file() else None
            )
            payload["migrated"] = (pw.get("output") or {}).get("migrated") or []
            payload["password_ok"] = bool(pw.get("ok"))
            payload["plain_readable"] = {p.name: _sqlite_plain_reads(p) for p in dbs}
            payload["key_hex"] = (
                key_file.read_text(encoding="utf-8").strip().split(":")[-1] if key_file.is_file() else ""
            )
    finally:
        if getattr(rt, "_thread", None) and rt._thread.is_alive():
            rt.shutdown()
    out.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return 0


def _clean_child_env() -> dict[str, str]:
    """Environment for a child instance: drop anything this process derived."""
    drop = ("SECUREDM_", "VOICE_", "CHATROOM_", "DM_", "SIMPLEX_", "PYTHON")
    env = {k: v for k, v in os.environ.items() if not k.startswith(drop) and k != "TOKEN_FILE"}
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _state_off(pkg: Path, data: Path, out: Path) -> int:
    """CHATROOM_STATE=0 means the relay must not persist rooms at all."""
    env, _db_prefix = _prepare_data_dir(pkg, data, "offprobe")
    env["CHATROOM_STATE"] = "0"
    os.environ.update(env)
    for p in (str(pkg), str(pkg / "vendor")):
        if p not in sys.path:
            sys.path.insert(0, p)
    import chatroom_relay as cr  # noqa: PLC0415

    room = cr.Room("off-room")
    room.seq = 1
    room.history = [{"seq": 1, "ts": time.time(), "user_id": "u1", "kind": "text", "text": "hi"}]
    cr._ROOMS[room.room_id] = room
    cr._save_state()
    out.write_text(
        json.dumps({"state_file": str(cr._STATE_FILE) if cr._STATE_FILE else None}),
        encoding="utf-8",
    )
    return 0


def _state_off_case(pkg: Path, tmp: Path, res: Results) -> None:
    root = tmp / "off"
    root.mkdir(parents=True, exist_ok=True)
    out = root / "state_off.json"
    run = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--state-off", str(root / "data"), str(out)],
        env=_clean_child_env(),
        capture_output=True,
        text=True,
        encoding="mbcs",
        errors="replace",
        timeout=180,
    )
    info = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    written = sorted(p.name for p in (root / "data").glob("chatroom_state*.json"))
    res.add(
        "CHATROOM_STATE=0 disables relay persistence",
        run.returncode == 0 and info.get("state_file") is None and not written,
        f"state_file={info.get('state_file')} written={written}" if run.returncode == 0 else (run.stderr or "")[-160:],
    )


def _dual_instance(pkg: Path, tmp: Path, res: Results) -> None:
    """Two instances, two processes, two data dirs: nothing may be shared."""
    root = tmp / "dual"
    root.mkdir(parents=True, exist_ok=True)
    child_env = _clean_child_env()
    info: dict[str, dict] = {}
    # alpha gets a chat-history password, bravo must stay plaintext and unaffected
    plan = (("a", "alpha", "alpha-pass-1234"), ("b", "bravo", "-"))
    for label, inst, password in plan:
        out = root / f"{label}.json"
        run = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--worker", str(root / label), inst, str(out), password],
            env=child_env,
            capture_output=True,
            text=True,
            encoding="mbcs",
            errors="replace",
            timeout=300,
        )
        info[label] = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
        res.add(
            f"dual instance {inst}: worker ok",
            run.returncode == 0 and bool(info[label].get("ok")),
            (run.stderr or "").strip()[-160:] or str(info[label].get("db_prefix")),
        )

    a, b = info.get("a", {}), info.get("b", {})
    if not (a and b):
        # already reported by the worker checks above; nothing left to compare
        return

    res.add(
        "dual instance: separate db dirs",
        a["db_prefix"] != b["db_prefix"],
        f"{a['db_prefix']} vs {b['db_prefix']}",
    )
    res.add(
        "dual instance: own DB files each",
        len(a["db_files"]) >= 2
        and len(b["db_files"]) >= 2
        and all(v > 0 for v in list(a["db_bytes"].values()) + list(b["db_bytes"].values())),
        f"{a['db_files']} vs {b['db_files']}",
    )
    res.add(
        "dual instance: distinct identity keys",
        a["identity_key_sha"] != b["identity_key_sha"]
        and a["identity_pub_sha"] != b["identity_pub_sha"]
        and a["identity_pub"] != b["identity_pub"],
        f"{a['identity_fingerprint']} vs {b['identity_fingerprint']}",
    )
    res.add(
        "dual instance: owner pins own prefix",
        a["owner"] == a["db_prefix"] and b["owner"] == b["db_prefix"],
        f"{a['owner']} vs {b['owner']}",
    )
    res.add(
        "dual instance: separate trust roots",
        a["trust_file"] != b["trust_file"]
        and a["trust"]["contacts"].get("4242", {}).get("display") == "own-alpha"
        and b["trust"]["contacts"].get("4242", {}).get("display") == "own-bravo",
        f"{a['trust_file']} vs {b['trust_file']}",
    )
    # cross-assertion: password on alpha only -> alpha encrypted, bravo still plaintext
    res.add(
        "dual instance: only alpha has a db key",
        bool(a.get("key_file")) and a.get("key_sha") and not b.get("key_file"),
        f"alpha key={a.get('key_sha')} bravo key={b.get('key_file')}",
    )
    res.add(
        "dual instance: alpha DBs encrypted, bravo DBs plaintext",
        bool(a.get("password_ok"))
        and len(a.get("migrated") or []) >= 2
        and not any(a.get("plain_readable", {}).values())
        and all(b.get("plain_readable", {}).values()),
        f"alpha plain={a.get('plain_readable')} bravo plain={b.get('plain_readable')}",
    )
    alpha_key = str(a.get("key_hex") or "")
    bravo_dbs = [Path(b["db_prefix"]).parent / name for name in b.get("db_files", [])]
    if alpha_key and bravo_dbs:
        opened, detail = _sqlcipher_reads(bravo_dbs[0], alpha_key)
    else:
        opened, detail = True, "missing alpha key or bravo DB"
    res.add("dual instance: alpha key cannot open bravo DB", not opened, detail)

    cross = [p.name for p in (root / "a").rglob("*") if "bravo" in p.name]
    cross += [p.name for p in (root / "b").rglob("*") if "alpha" in p.name]
    res.add("dual instance: no cross-instance files", not cross, str(cross) if cross else "clean")


def _sqlite_plain_reads(db: Path) -> bool:
    try:
        conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
        try:
            conn.execute("select count(*) from sqlite_master").fetchone()
            return True
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        return False


def _sqlcipher_reads(db: Path, key_hex: str) -> tuple[bool, str]:
    try:
        from sqlcipher3 import dbapi2 as sqlcipher
    except Exception as exc:  # noqa: BLE001
        return False, f"sqlcipher3 unavailable in package: {exc!r}"
    try:
        conn = sqlcipher.connect(str(db))
        try:
            conn.execute(f"PRAGMA key = '{key_hex}'")
            tables = conn.execute("select count(*) from sqlite_master").fetchone()[0]
            integrity = conn.execute("pragma integrity_check").fetchone()[0]
            return integrity == "ok", f"{tables} tables, integrity {integrity}"
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


def main() -> int:
    if sys.argv[1:2] == ["--worker"]:
        if len(sys.argv) not in (5, 6):
            sys.exit("usage: --worker <data_dir> <instance> <out.json> [password|-]")
        pkg = Path(sys.executable).resolve().parents[2]
        return _worker(
            pkg,
            Path(sys.argv[2]),
            sys.argv[3],
            Path(sys.argv[4]),
            sys.argv[5] if len(sys.argv) == 6 else "-",
        )
    if sys.argv[1:2] == ["--state-off"]:
        if len(sys.argv) != 4:
            sys.exit("usage: --state-off <data_dir> <out.json>")
        pkg = Path(sys.executable).resolve().parents[2]
        return _state_off(pkg, Path(sys.argv[2]), Path(sys.argv[3]))
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--package", default=str(DEFAULT_PACKAGE))
    ap.add_argument("--keep", action="store_true", help="keep the temp data dir")
    args = ap.parse_args()

    pkg = Path(args.package).expanduser().resolve()
    _reexec_in_package(pkg)

    res = Results()
    if not (pkg / "libs").is_dir():
        sys.exit(f"FAIL: package libs missing: {pkg / 'libs'}")

    tmp = Path(tempfile.mkdtemp(prefix="securedm-paths-"))
    data = tmp / "data"
    data.mkdir()
    env, db_prefix = _prepare_data_dir(pkg, data, "smoke")
    os.environ.update(env)
    for p in (str(pkg), str(pkg / "vendor")):
        if p not in sys.path:
            sys.path.insert(0, p)

    home_root = Path.home() / ".local" / "share" / "aureon"
    home_before = _snapshot(home_root)
    print(f"package  : {pkg}")
    print(f"temp data: {data}")
    print(f"home root: {home_root} ({len(home_before)} files, must stay untouched)\n")

    web = None
    try:
        import securedm_web as web  # noqa: PLC0415

        # 1) real SimpleX profile -> plaintext SQLite DBs under the temp prefix
        setup = web.api_setup("smoke")
        ok = bool(setup.get("ok"))
        dbs = sorted(db_prefix.parent.glob(db_prefix.name + "_*.db"))
        res.add("api_setup ok", ok, str(setup.get("output") or setup.get("error")))
        res.add(
            "setup created DBs in temp prefix",
            ok and len(dbs) >= 2 and all(_sqlite_plain_reads(d) for d in dbs),
            ", ".join(f"{d.name} {d.stat().st_size}B" for d in dbs) or "none",
        )

        # 2) chat-history password, SQLCipher migration, unlock and the 2FA gate
        _password_section(web, db_prefix, dbs, res)

        # 3) per-identity Ed25519 keys (signing root, isolated by db_prefix)
        import simplex_integrity as si  # noqa: PLC0415

        rt_i = si._runtime()
        ident = si._load_or_create_identity(rt_i)
        key_p, pub_p = si._identity_key_paths(rt_i)
        owner_p = si._identity_owner_path(rt_i)
        key_bytes = key_p.read_bytes() if key_p.is_file() else b""
        pub_bytes = pub_p.read_bytes() if pub_p.is_file() else b""
        owner = owner_p.read_text(encoding="utf-8").strip() if owner_p.is_file() else ""
        expected_pub = ident.public_key().public_bytes_raw()
        res.add(
            "identity keys under temp db prefix",
            key_p.is_file() and pub_p.is_file() and key_p.parent == db_prefix.parent,
            f"{key_p.parent}",
        )
        res.add(
            "identity key pair consistent",
            len(key_bytes) == 32 and pub_bytes == expected_pub and len(pub_bytes) == 32,
            f"priv={len(key_bytes)}B pub={len(pub_bytes)}B",
        )
        res.add(
            "identity owner file pins this instance",
            owner == str(db_prefix),
            owner or "<missing>",
        )

        # 3b) per-contact pubkey store (TOFU anti-downgrade), same isolated directory
        pubkeys_p = si._pubkeys_file(rt_i)
        si._save_pubkeys(rt_i, {"contacts": {"4242": {"pubkey_b64": "c21va2UtcHVia2V5", "first_seen": 1.0}}})
        loaded = si._load_pubkeys(rt_i)
        res.add(
            "contact pubkeys store in temp",
            pubkeys_p.is_file() and pubkeys_p.parent == db_prefix.parent and "4242" in loaded.get("contacts", {}),
            str(pubkeys_p),
        )

        # 3c) negative: a key pair owned by another instance must never be reused
        own_fingerprint = si._identity_fingerprint(rt_i)
        owner_p.write_text(str(db_prefix) + "-other-instance", encoding="utf-8")
        refusal = ""
        try:
            si._load_or_create_identity(rt_i)
        except RuntimeError as exc:
            refusal = str(exc)
        finally:
            owner_p.write_text(owner, encoding="utf-8")
        res.add(
            "identity key refuses foreign owner",
            "属主不符" in refusal,
            refusal.splitlines()[0][:90] if refusal else "loaded without error",
        )
        res.add(
            "identity key usable again after owner restored",
            si._identity_fingerprint(rt_i) == own_fingerprint,
            own_fingerprint,
        )

        # 4) integrity trust root
        want_trust = Path(env["SECUREDM_INTEGRITY_TRUST_FILE"])
        si._set_trust_key(4242, "ab" * 32, "smoke-contact")
        trust_data = json.loads(want_trust.read_text(encoding="utf-8")) if want_trust.is_file() else {}
        res.add(
            "trust root written in temp",
            want_trust.is_file() and "4242" in trust_data.get("contacts", {}),
            str(want_trust),
        )

        # 5) chatroom relay state
        import chatroom_relay as cr  # noqa: PLC0415

        want_state = Path(env["CHATROOM_STATE"])
        room = cr.Room("smoke-room")
        room.seq = 1
        room.history = [{"seq": 1, "ts": time.time(), "user_id": "u1", "kind": "text", "text": "hi"}]
        cr._ROOMS[room.room_id] = room
        cr._save_state()
        state_data = json.loads(want_state.read_text(encoding="utf-8")) if want_state.is_file() else {}
        res.add(
            "relay state written in temp",
            "smoke-room" in state_data and want_state.is_file(),
            str(want_state),
        )
        cr._ROOMS.pop(room.room_id, None)

        # 6) voice billing ledger + audit
        import voice_billing as vb  # noqa: PLC0415

        want_ledger = Path(env["VOICE_BILLING_PATH"])
        want_audit = Path(env["VOICE_BILLING_AUDIT"])
        vb.grant_seconds("smoke-acct", 60, note="smoke")
        ledger = json.loads(want_ledger.read_text(encoding="utf-8")) if want_ledger.is_file() else {}
        audit_lines = want_audit.read_text(encoding="utf-8").strip().splitlines() if want_audit.is_file() else []
        res.add(
            "billing ledger written in temp",
            "smoke-acct" in ledger.get("accounts", {}) and want_ledger.is_file(),
            str(want_ledger),
        )
        res.add("billing audit appended in temp", len(audit_lines) >= 1, f"{len(audit_lines)} line(s)")

        # 6b) billing semantics: consume, redeem, expired code, expired balance
        acct = "smoke-consume"
        vb.grant_seconds(acct, 120, note="smoke-consume")
        before = vb.plan_snapshot(acct)
        still_ok, snap = vb.consume(acct, 60, room="smoke")
        res.add(
            "billing consume deducts 60s",
            bool(still_ok) and snap.get("remaining_sec") == before["remaining_sec"] - 60,
            f"{before['remaining_sec']} -> {snap.get('remaining_sec')}",
        )
        drained, snap_empty = vb.consume(acct, 10 ** 6, room="smoke")
        res.add(
            "billing consume reports depletion",
            not drained
            and snap_empty.get("remaining_sec") == 0
            and snap_empty.get("reason") == "voice_quota_exhausted",
            f"remaining={snap_empty.get('remaining_sec')} reason={snap_empty.get('reason')}",
        )

        codes = vb.mint_codes(10, 1, note="smoke-mint")
        redeemed, snap_r = vb.redeem("smoke-redeem", codes[0]) if codes else (False, {})
        res.add(
            "billing redeem adds 600s",
            bool(redeemed) and snap_r.get("redeemed_sec") == 600 and int(snap_r.get("balance_sec") or 0) >= 600,
            f"codes={len(codes)} redeemed={snap_r.get('redeemed_sec')} balance={snap_r.get('balance_sec')}",
        )
        reused, reuse_info = vb.redeem("smoke-redeem", codes[0]) if codes else (False, {})
        res.add(
            "billing redeem rejects reused code",
            not reused and reuse_info.get("error") == "code_used",
            str(reuse_info.get("error")),
        )

        expired_codes = vb.mint_codes(5, 1, note="smoke-expire", days=1)
        ledger = json.loads(want_ledger.read_text(encoding="utf-8"))
        ledger["codes"][expired_codes[0]]["expires_at"] = time.time() - 5
        want_ledger.write_text(json.dumps(ledger, ensure_ascii=False, indent=2), encoding="utf-8")
        exp_ok, exp_info = vb.redeem("smoke-redeem", expired_codes[0])
        res.add(
            "billing redeem rejects expired code",
            not exp_ok and exp_info.get("error") == "code_expired",
            str(exp_info.get("error")),
        )

        acct_exp = "smoke-expired-balance"
        vb.grant_seconds(acct_exp, 600, note="smoke-grant")
        ledger = json.loads(want_ledger.read_text(encoding="utf-8"))
        ledger["accounts"][acct_exp]["balance_expires_at"] = time.time() - 60
        want_ledger.write_text(json.dumps(ledger, ensure_ascii=False, indent=2), encoding="utf-8")
        snap_exp = vb.plan_snapshot(acct_exp)
        vb.consume(acct_exp, 30, room="smoke")
        raw_after = (json.loads(want_ledger.read_text(encoding="utf-8"))["accounts"][acct_exp] or {}).get("balance_sec")
        res.add(
            "billing expired balance not counted or charged",
            snap_exp.get("balance_sec") == 0 and snap_exp.get("balance_raw_sec") == 600 and raw_after == 600,
            f"effective={snap_exp.get('balance_sec')} raw={snap_exp.get('balance_raw_sec')} raw_after_consume={raw_after}",
        )
        events = {
            json.loads(line)["event"]
            for line in want_audit.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }
        res.add("billing audit records grant/consume/redeem", {"grant", "consume", "redeem"} <= events, str(sorted(events)))

        # 7) remaining settings files: open api, group agent key, seats/secrets/policy/tasks
        import securedm_collab_bus as collab  # noqa: PLC0415

        def wrote(key: str, result: dict | None = None) -> tuple[bool, str]:
            p = Path(env[key])
            ok = bool(result.get("ok")) if result is not None else True
            return ok and p.is_file(), str(p)

        oa = web.api_open_api_settings_set(enabled=True, preferred_port=18899)
        ok, detail = wrote("SECUREDM_OPEN_API_FILE", oa)
        res.add("open api settings file", ok, detail)

        gident = web._group_agent_identity()
        ok, detail = wrote("SECUREDM_GROUP_AGENT_KEY_FILE")
        res.add("group agent key file", ok and bool(gident.user_id), detail)

        seat = web.api_collab_set({"action": "seat_upsert", "seat_id": "smoke-seat", "name": "smoke", "kind": "agent"})
        ok, detail = wrote("SECUREDM_SEATS_FILE", seat)
        res.add("seats file", ok, detail)

        sec = collab.save_seat_secrets({"smoke-seat": "smoke-not-a-real-key"})
        ok, detail = wrote("SECUREDM_SEAT_SECRETS_FILE", sec)
        res.add("seat secrets file", ok, detail)

        pol = web.api_collab_set({"action": "mention_policy", "room": "smoke", "allow_agent_mention_agent": True})
        ok, detail = wrote("SECUREDM_ROOM_POLICY_FILE", pol)
        res.add("room policy file", ok, detail)

        task = web.api_collab_set({"action": "task_upsert", "task_id": "smoke-task", "title": "smoke", "room": "smoke"})
        ok, detail = wrote("SECUREDM_TASKS_FILE", task)
        res.add("tasks file", ok, detail)

        # 8) pack export -> SECUREDM_PACK_EXPORTS_DIR, download dir -> download_dir.txt
        export = collab.export_pack_zip()
        exports_dir = Path(env["SECUREDM_PACK_EXPORTS_DIR"])
        zips = sorted(exports_dir.glob("*.zip")) if exports_dir.is_dir() else []
        res.add(
            "pack export zip in temp",
            bool(export.get("ok"))
            and bool(zips)
            and all(p.stat().st_size > 0 for p in zips),
            str((export.get("output") or {}).get("zip_path") or export.get("error") or "no zip"),
        )

        want_dl = data / "downloads"
        setdl = web.api_set_download_dir(str(want_dl))
        dl_txt = db_prefix.parent / "download_dir.txt"
        effective = (web.api_get_download_dir().get("output") or {}).get("effective")
        res.add(
            "download dir override in temp",
            bool(setdl.get("ok"))
            and dl_txt.is_file()
            and dl_txt.read_text(encoding="utf-8").strip() == str(want_dl),
            str(dl_txt),
        )
        res.add("download dir effective == override", effective == str(want_dl), str(effective))

        # the real file-receipt path: runtime boot creates the libsimplex folders
        files_root = db_prefix.parent / "simplex_files_root"
        rt_dl = files_root / "downloads"
        res.add(
            "simplex_files downloads+tmp created beside db prefix",
            rt_dl.is_dir() and (files_root / "tmp").is_dir(),
            str(rt_dl),
        )
        res.add(
            "runtime download dir is simplex_files/downloads",
            getattr(web._rt(), "_file_download_dir", "") == str(rt_dl),
            str(getattr(web._rt(), "_file_download_dir", "")),
        )
    finally:
        try:
            if web is not None:
                rt = web._rt()
                if getattr(rt, "_thread", None) and rt._thread.is_alive():
                    rt.shutdown()
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] runtime shutdown: {exc!r}")

    # negative: CHATROOM_STATE=0 must switch relay persistence off (own process)
    _state_off_case(pkg, tmp, res)

    # two instances side by side: separate DBs, identity keys, owners, trust roots
    _dual_instance(pkg, tmp, res)

    # nothing may have leaked into the real user data dir
    home_after = _snapshot(home_root)
    leaked = _diff(home_before, home_after)
    res.add("user aureon dir untouched", not leaked, f"changed: {leaked}" if leaked else f"{len(home_after)} files")

    code = res.report()
    if args.keep:
        print(f"\nkept temp dir: {tmp}")
    else:
        shutil.rmtree(tmp, ignore_errors=True)
        print(f"\ntemp dir removed: {tmp}")
    return code


if __name__ == "__main__":
    sys.exit(main())
