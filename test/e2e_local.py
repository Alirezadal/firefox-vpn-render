# End-to-end test of the local Render (Node.js) app (`node --env-file=.env src/main.js`).
# Mirrors test_tcp.py: starts sing-box with one VLESS+WS outbound per country,
# fetches api.ipify.org through the app -> Firefox edge and checks the exit
# country with ipinfo.io.
#
# Usage: python test/e2e_local.py [base_host] [base_port] [--tls]
#   default: 127.0.0.1 8788 (plain ws from the local Node server)
#   --tls:   connect with TLS (wss://, e.g. the deployed Render service)
import json, os, re, subprocess, sys, time

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT = os.path.dirname(ROOT)
SB = os.environ.get("SING_BOX") or os.path.join(PROJECT, "windows", "bin", "sing-box.exe")
OUTDIR = os.path.join(os.environ.get("TEMP", "."), "opencode", "rendertest")
os.makedirs(OUTDIR, exist_ok=True)

args = [a for a in sys.argv[1:] if not a.startswith("--")]
USE_TLS = "--tls" in sys.argv
HOST = args[0] if len(args) > 0 else "127.0.0.1"
PORT = int(args[1]) if len(args) > 1 else 8788

# Read UUID from .env (or the environment).
UUID = os.environ.get("UUID", "").strip()
env_file = os.path.join(ROOT, ".env")
if not UUID and os.path.exists(env_file):
    for line in open(env_file, encoding="utf-8"):
        m = re.match(r"^\s*UUID\s*=\s*(.+?)\s*$", line)
        if m:
            UUID = m.group(1).strip().strip('"')
            break
if not UUID:
    sys.exit("UUID not found in render/.env")

COUNTRIES = [("US", "us"), ("DE", "de"), ("JP", "jp"), ("AU", "au"), ("AR", "ar"), ("ZA", "za")]


def curl(url, socks_port, timeout=25):
    r = subprocess.run(["curl", "-sS", "--max-time", str(timeout),
                        "--socks5-hostname", f"127.0.0.1:{socks_port}", url],
                       capture_output=True, text=True, timeout=timeout + 10)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def make_outbound(cc):
    ob = {
        "type": "vless",
        "tag": "proxy",
        "server": HOST,
        "server_port": PORT,
        "uuid": UUID,
        "transport": {
            "type": "ws",
            "path": f"/{cc.lower()}",
            "headers": {"Host": f"{HOST}:{PORT}"},
        },
    }
    if USE_TLS:
        ob["tls"] = {"enabled": True, "server_name": HOST}
    return ob


fail = []
base_port = 22600
for idx, (cc, _) in enumerate(COUNTRIES):
    sp = base_port + idx
    cfg = {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": sp}],
        "outbounds": [make_outbound(cc)],
    }
    fn = os.path.join(OUTDIR, f"w_{cc}.json")
    with open(fn, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([SB, "run", "-c", fn], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok = False
        out = ""
        for attempt in range(30):
            if proc.poll() is not None:
                break
            rc, out, err = curl("https://api.ipify.org", sp, 12)
            if rc == 0 and re.match(r"^[0-9a-fA-F:.]{3,45}$", out):
                ok = True
                break
            time.sleep(0.5)
        if not ok:
            fail.append((cc, "no connection"))
            print(f"FAIL {cc}: no connection (rc={proc.poll()})")
            continue
        ip = out
        rc2, info, _ = curl(f"https://ipinfo.io/{ip}/json", sp, 15)
        real_cc = "?"
        if rc2 == 0:
            try:
                real_cc = json.loads(info).get("country", "?")
            except Exception:
                pass
        status = "OK" if real_cc == cc else "MISMATCH"
        if status != "OK":
            fail.append((cc, f"{ip} -> {real_cc}"))
        print(f"{status} {cc} VLESS+WS exit {ip} ipinfo={real_cc}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()

print("\nRESULT:", "ALL PASS" if not fail else f"{len(fail)} FAIL")
for f in fail:
    print("  FAIL:", f)
sys.exit(1 if fail else 0)
