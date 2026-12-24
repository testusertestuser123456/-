#!/bin/bash
set -euo pipefail
umask 077

IP=${1:-}
SSH_PORT=${2:-2222}
LOG_MB=${3:-20}
DIR=$PWD/test-server
NAME=test-server

die() { echo "Error: $*" >&2; exit 1; }
in_use() { ss -Hltn | awk '{print $4}' | grep -q ":$1\$"; }

[[ "$IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] \
  || die "Usage: sudo bash setup.sh SERVER_IP [SSH_PORT] [LOG_MB]"
[[ "$SSH_PORT" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$SSH_PORT" -le 65535 ] || die "Invalid port: $SSH_PORT"
[[ "$LOG_MB" =~ ^[1-9][0-9]{0,4}$ ]] || die "Invalid log size: $LOG_MB"
case "$SSH_PORT" in 22|80|443) die "SSH port must not be 22, 80 or 443" ;; esac
[ "$(id -u)" = 0 ] || die "Run this script with sudo"
for c in docker openssl ssh-keygen ss; do
  command -v "$c" >/dev/null || die "$c is not installed"
done
docker info >/dev/null 2>&1 || die "Docker is not running"

mkdir -p "$DIR"/{config,hostkeys,certs,www,logs}
cd "$DIR"

[ -s config/s ] || echo "m$(openssl rand -hex 10)" > config/s
[ -f maint_key ] || ssh-keygen -q -t ed25519 -N '' -C maint -f maint_key
cp maint_key.pub config/k
[ -f hostkeys/key ] || ssh-keygen -q -t ed25519 -N '' -C host -f hostkeys/key

if [ ! -f certs/server.crt ] || [ "$(cat certs/ip 2>/dev/null)" != "$IP" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$IP" \
    -addext "subjectAltName=IP:$IP" \
    -keyout certs/server.key -out certs/server.crt 2>/dev/null
  echo "$IP" > certs/ip
fi

[ -f www/index.html ] || cat > www/index.html <<'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Test Server</title>
<style>
body { font-family: sans-serif; display: grid; place-items: center; min-height: 100vh; margin: 0; background: #10151c; color: #e6edf3; }
main { text-align: center; }
span { color: #3fb950; }
</style>
</head>
<body>
<main>
<h1>Test Server</h1>
<p>Status: <span>running</span></p>
</main>
</body>
</html>
EOF

cat > nginx.conf <<'EOF'
worker_processes 1;
daemon off;
pid /run/nginx.pid;
error_log stderr crit;
events { worker_connections 1024; }
http {
    include /etc/nginx/mime.types;
    server_tokens off;
    log_format event escape=json '{"src":"$remote_addr","port":$server_port,"method":"$request_method","uri":"$request_uri","raw":"$request","status":$status,"agent":"$http_user_agent"}';
    access_log /dev/stdout event;
    server {
        listen 80 default_server;
        listen 443 ssl default_server;
        ssl_certificate /certs/server.crt;
        ssl_certificate_key /certs/server.key;
        root /www;
        index index.html;
        location / { try_files $uri $uri/ =404; }
    }
}
EOF

cat > sshd_maint <<'EOF'
HostKey /hostkeys/key
PidFile none
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM no
AllowGroups maint
AuthorizedKeysFile /etc/ssh/maint_keys
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PrintMotd no
EOF

cat > sshd_trap <<'EOF'
HostKey /hostkeys/key
PidFile none
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM no
AllowUsers no-login-allowed
AuthorizedKeysFile none
DisableForwarding yes
LoginGraceTime 30
EOF

cat > monitor.py <<'EOF'
#!/usr/bin/env python3
import fcntl
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque

SSH_PORT = int(os.environ["SSH_PORT"])
TRAP = os.environ.get("TRAP") == "1"
LOG = "/logs/events.jsonl"
MAX_LOG = int(os.environ["LOG_MB"]) * 1024 * 1024 // 2
SCAN_PORTS = 5
IDLE = 4
MAX_SOURCES = 10000

TOOLS = re.compile(r"nmap|nikto|sqlmap|gobuster|ffuf|dirb|feroxbuster|wpscan|nuclei|masscan|zgrab|hydra|whatweb|wfuzz|acunetix|nessus|openvas", re.I)
ATTACKS = [
    ("path traversal", re.compile(r"\.\./|\.\.%2f|%2e%2e|/etc/passwd", re.I)),
    ("SQL injection", re.compile(r"union(\s|%20|\+)+(all(\s|%20|\+)+)?select|(%27|')(\s|%20|\+)*or(\s|%20|\+)|sleep\(\d", re.I)),
    ("XSS", re.compile(r"<script|%3cscript|javascript:", re.I)),
    ("command injection", re.compile(r"\$\{jndi:|(;|%3b|\||%7c)(\s|%20|\+)*(id|cat|wget|curl|sh|bash)\b", re.I)),
    ("sensitive file", re.compile(r"/\.(env|git|ssh|aws|htpasswd|svn)|wp-login|wp-config|phpmyadmin|/cgi-bin/", re.I)),
]

lock = threading.RLock()
sessions = {}
seen = defaultdict(float)
answered = {}
missing = defaultdict(deque)
failures = defaultdict(deque)
alerted = {}


def clean(value, limit=200):
    text = "".join(c if c.isprintable() else "?" for c in str(value))
    return text if len(text) <= limit else text[:limit] + "..."


def emit(kind, level, src, port, detail):
    event = {"ts": round(time.time(), 6), "type": kind, "level": level,
             "src": clean(src, 64), "port": port, "detail": clean(detail, 400)}
    with lock:
        if os.path.exists(LOG) and os.path.getsize(LOG) > MAX_LOG:
            os.replace(LOG, LOG + ".1")
        with open(LOG, "a") as f:
            f.write(json.dumps(event) + "\n")
    print(level, kind, event["src"], port, event["detail"], flush=True)


def limited(table, src, value, count, window=60):
    now = time.time()
    with lock:
        q = table[src]
        q.append((now, value))
        while q and now - q[0][0] > window:
            q.popleft()
        distinct = len({v for _, v in q})
        key = (id(table), src)
        if distinct >= count and now - alerted.get(key, 0) > window:
            alerted[key] = now
            return distinct
    return 0


def mark(src, port):
    with lock:
        answered[(src, port)] = time.time()


def handle_web(line):
    try:
        e = json.loads(line)
    except ValueError:
        return
    src, port, status = e["src"], e["port"], e["status"]
    mark(src, port)
    agent = e["agent"] or "no user agent"
    if e["method"]:
        text = f'{e["method"]} {clean(e["uri"] or e["raw"].partition(" ")[2], 120)} -> {status}'
    else:
        text = f'invalid request "{clean(e["raw"], 80)}" -> {status}'
    notes = [name for name, rx in ATTACKS if rx.search(e["uri"] or e["raw"])]
    tool = TOOLS.search(agent)
    if tool:
        notes.append(f"scanner tool: {tool.group(0).lower()}")
    if notes:
        emit("WEB", "ALERT", src, port, f'{text} [{", ".join(notes)}]')
    else:
        emit("WEB", "INFO" if status < 400 else "WARN", src, port, f"{text} ({clean(agent, 60)})")
    if status == 404 and limited(missing, src, e["uri"], 15):
        emit("SCAN", "ALERT", src, port, "WEB PATH SCAN: many different missing pages requested within 60s")


FAILED = re.compile(r"^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port (\d+) ssh2")
ACCEPTED = re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)")
CLOSED = re.compile(r"^(?:Connection (?:closed|reset) by|Disconnected from) (?:invalid|authenticating) user (.*) (\S+) port (\d+)")


def handle_ssh(port):
    counted = {}

    def handle(line):
        line = line.strip()
        m = ACCEPTED.match(line)
        if m:
            mark(m[3], port)
            emit("SSH", "OK", m[3], port, f"LOGIN OK user={m[2]} method={m[1]}")
            return
        m = FAILED.match(line)
        if m:
            if m[1] == "none":
                return
            method, user, src, sport = m.groups()
            counted[(src, sport)] = time.time()
        else:
            m = CLOSED.match(line)
            if not m:
                return
            user, src, sport = m.groups()
            if counted.pop((src, sport), None):
                return
            method = "none"
        if len(counted) > 5000:
            counted.clear()
        mark(src, port)
        emit("SSH", "WARN", src, port, f"LOGIN FAILED user={clean(user, 40)} method={method}")
        if limited(failures, src, time.time(), 5):
            emit("SSH", "ALERT", src, port, "BRUTE FORCE: 5 or more failed logins within 60s")
    return handle


def local_addresses():
    found = {"127.0.0.1"}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _, name in socket.if_nameindex():
        try:
            found.add(socket.inet_ntoa(fcntl.ioctl(s, 0x8915, struct.pack("256s", name.encode()[:15]))[20:24]))
        except OSError:
            pass
    s.close()
    return found


def open_ports():
    ports = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                next(f)
                for row in f:
                    parts = row.split()
                    if parts[3] == "0A":
                        ports.add(int(parts[1].rsplit(":", 1)[1], 16))
        except OSError:
            pass
    return ports


def port_list(ports, limit=12):
    ports = sorted(ports)
    text = ",".join(map(str, ports[:limit]))
    return text + (f",... (+{len(ports) - limit})" if len(ports) > limit else "")


def scan_name(flags):
    if flags & 0x12 == 0x02:
        return "SYN"
    if flags & 0x3F == 0:
        return "NULL"
    if flags & 0x3F == 0x01:
        return "FIN"
    if flags & 0x3F == 0x29:
        return "XMAS"
    return None


def on_packet(src, port, kind):
    now = time.time()
    announce = False
    with lock:
        s = sessions.get(src)
        if s is None:
            if len(sessions) >= MAX_SOURCES:
                return
            s = sessions[src] = {"start": now, "ports": set(), "kinds": set(), "ping": False, "scan": False}
        s["last"] = now
        if kind == "PING":
            s["ping"] = True
            return
        s["ports"].add(port)
        s["kinds"].add(kind)
        if not s["scan"] and len(s["ports"]) >= SCAN_PORTS:
            s["scan"] = announce = True
    if announce:
        emit("SCAN", "ALERT", src, "-", f"PORT SCAN STARTED type={'/'.join(sorted(s['kinds']))}")


def sniff():
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    local, refreshed = local_addresses(), time.time()
    while True:
        data, addr = sock.recvfrom(128)
        if addr[2] != 0 or len(data) < 28:
            continue
        if time.time() - refreshed > 10:
            local, refreshed = local_addresses(), time.time()
        if socket.inet_ntoa(data[16:20]) not in local:
            continue
        if struct.unpack("!H", data[6:8])[0] & 0x1FFF:
            continue
        head = (data[0] & 15) * 4
        src = socket.inet_ntoa(data[12:16])
        if src.startswith("127."):
            continue
        if data[9] == 1 and data[head] == 8:
            on_packet(src, 0, "PING")
        elif data[9] == 6 and len(data) >= head + 14:
            kind = scan_name(data[head + 13])
            if kind:
                on_packet(src, struct.unpack("!H", data[head + 2:head + 4])[0], kind)


def flush():
    while True:
        time.sleep(1)
        now = time.time()
        with lock:
            done = [(k, sessions.pop(k)) for k in list(sessions) if now - sessions[k]["last"] > IDLE]
            replied = dict(answered)
            for k in [k for k, t in answered.items() if now - t > 120]:
                del answered[k]
            for table in (missing, failures):
                for k in [k for k, q in table.items() if not q or now - q[-1][0] > 120]:
                    del table[k]
            for k in [k for k, t in alerted.items() if now - t > 120]:
                del alerted[k]
        listening = open_ports() if done else set()
        for src, s in done:
            if s["scan"]:
                hit = s["ports"] & listening
                emit("SCAN", "ALERT", src, "-",
                     f"PORT SCAN FINISHED type={'/'.join(sorted(s['kinds']))} ports={len(s['ports'])} "
                     f"time={s['last'] - s['start']:.1f}s open=[{port_list(hit)}] tried=[{port_list(s['ports'], 8)}]")
                continue
            if s["ping"]:
                emit("PING", "INFO", src, "-", "ping received")
            for port in sorted(s["ports"]):
                if replied.get((src, port), 0) >= s["start"] - 1:
                    continue
                if port in listening:
                    emit("CONN", "INFO", src, port, "connected to open port, no request or login")
                else:
                    emit("CONN", "WARN", src, port, "tried closed port")


def guard(target, *args):
    try:
        target(*args)
    except BaseException as e:
        print(f"fatal: {target.__name__}: {e!r}", file=sys.stderr, flush=True)
    os._exit(1)


def follow(proc, stream, handler):
    for raw in stream:
        line = raw.decode("utf-8", "replace")
        try:
            handler(line)
        except Exception as e:
            print(f"parse error: {e!r}", file=sys.stderr, flush=True)
    raise RuntimeError(f"{proc.args[0]} stopped with code {proc.wait()}")


def main():
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    jobs = [(sniff,), (flush,)]
    web = subprocess.Popen(["/usr/sbin/nginx", "-c", "/etc/nginx/nginx.conf"], stdout=subprocess.PIPE)
    jobs.append((follow, web, web.stdout, handle_web))
    daemons = [(SSH_PORT, "/etc/ssh/sshd_maint")]
    if TRAP:
        daemons.append((22, "/etc/ssh/sshd_trap"))
    for port, conf in daemons:
        p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", conf, "-p", str(port)],
                             stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
        jobs.append((follow, p, p.stderr, handle_ssh(port)))
    for job in jobs:
        threading.Thread(target=guard, args=job, daemon=True).start()
    print("monitor started", flush=True)
    while True:
        signal.pause()


main()
EOF

cat > logs.py <<'EOF'
#!/usr/bin/env python3
import json
import os
import sys
import time
from collections import Counter, defaultdict

LOG = "/logs/events.jsonl"
COLORS = {"INFO": "0", "OK": "32", "WARN": "33", "ALERT": "1;31"}
COLOR = sys.stdout.isatty()
HELP = """Commands:
  logs            dashboard (last 24 hours)
  logs live       watch in real time (Ctrl+C to stop)
  logs web        web access on 80 and 443
  logs ssh        SSH logins on 22 and the maintenance port
  logs scan       scans
  logs conn       other connections and pings
  logs alert      alerts only
  logs ip ADDR    everything from one source
  logs all        everything
  logs help       this help
Add a number to change how many lines are shown: logs web 200"""


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if COLOR and code != "0" else text


def load():
    events = []
    for path in (LOG + ".1", LOG):
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    try:
                        events.append(json.loads(line))
                    except ValueError:
                        pass
    return events


def header():
    print(paint(f"{'TIME':<15} {'LEVEL':<6} {'TYPE':<5} {'SOURCE':<16} {'PORT':<6} DETAILS", "1"))


def show(e):
    when = time.strftime("%m-%d %H:%M:%S", time.localtime(e["ts"]))
    row = f"{when:<15} {e['level']:<6} {e['type']:<5} {e['src']:<16} {str(e['port']):<6} {e['detail']}"
    print(paint(row, COLORS.get(e["level"], "0")), flush=True)


def table(events, limit):
    if not events:
        print("  (none)")
        return
    header()
    for e in events[-limit:]:
        show(e)


def dashboard():
    since = time.time() - 86400
    events = [e for e in load() if e["ts"] >= since]
    kinds = Counter(e["type"] for e in events)
    alerts = [e for e in events if e["level"] == "ALERT"]
    print(paint("\n=== TEST SERVER : LAST 24 HOURS ===", "1;36"))
    print(f"Web requests: {kinds['WEB']}   SSH events: {kinds['SSH']}   Connections: {kinds['CONN']}   "
          f"Pings: {kinds['PING']}   " + paint(f"Alerts: {len(alerts)}", "1;31" if alerts else "0"))
    sources = defaultdict(Counter)
    last = {}
    for e in events:
        c = sources[e["src"]]
        c[e["type"]] += 1
        c["total"] += 1
        c["alert"] += e["level"] == "ALERT"
        last[e["src"]] = e["ts"]
    print(paint("\n--- TOP SOURCES ---", "1;36"))
    if sources:
        print(paint(f"{'SOURCE':<16} {'WEB':>6} {'SSH':>6} {'CONN':>6} {'SCAN':>6} {'ALERT':>6}  LAST SEEN", "1"))
        for src, c in sorted(sources.items(), key=lambda x: (-x[1]["alert"], -x[1]["total"]))[:10]:
            seen = time.strftime("%m-%d %H:%M:%S", time.localtime(last[src]))
            row = f"{src:<16} {c['WEB']:>6} {c['SSH']:>6} {c['CONN']:>6} {c['SCAN']:>6} {c['alert']:>6}  {seen}"
            print(paint(row, "1;31" if c["alert"] else "0"))
    else:
        print("  (none)")
    scans = [e for e in alerts if e["type"] != "WEB"]
    print(paint("\n--- SCANS AND BRUTE FORCE ---", "1;36"))
    table(scans, 8)
    print(paint("\n--- SUSPICIOUS WEB REQUESTS ---", "1;36"))
    table([e for e in alerts if e["type"] == "WEB"], 6)
    print(paint("\n--- LATEST EVENTS ---", "1;36"))
    table(events, 8)
    print("\nType 'logs live' to watch in real time, 'logs help' for all commands.\n")


def live():
    print("Watching in real time. Press Ctrl+C to stop, then type 'logs help' for other commands.")
    header()
    recent = load()
    for e in recent[-20:]:
        show(e)
    last = recent[-1]["ts"] if recent else 0
    f = None
    buffer = ""
    while True:
        if f is None:
            try:
                f = open(LOG)
            except FileNotFoundError:
                time.sleep(0.3)
                continue
        chunk = f.readline()
        if chunk:
            buffer += chunk
            if buffer.endswith("\n"):
                try:
                    e = json.loads(buffer)
                    if e["ts"] > last:
                        show(e)
                except ValueError:
                    pass
                buffer = ""
            continue
        try:
            rotated = os.stat(LOG).st_ino != os.fstat(f.fileno()).st_ino
        except FileNotFoundError:
            rotated = False
        if rotated:
            rest = f.read()
            for line in (buffer + rest).splitlines():
                try:
                    show(json.loads(line))
                except ValueError:
                    pass
            f.close()
            f = None
            buffer = ""
            continue
        time.sleep(0.3)


def main():
    args = sys.argv[1:]
    limit = 50
    if len(args) > 1 and args[-1].isdigit():
        limit = max(1, int(args.pop()))
    command = args[0] if args else ""
    filters = {"web": "WEB", "ssh": "SSH", "scan": "SCAN"}
    if not command:
        dashboard()
    elif command == "live":
        live()
    elif command in filters:
        table([e for e in load() if e["type"] == filters[command]], limit)
    elif command == "conn":
        table([e for e in load() if e["type"] in ("CONN", "PING")], limit)
    elif command == "alert":
        table([e for e in load() if e["level"] == "ALERT"], limit)
    elif command == "ip" and len(args) == 2:
        table([e for e in load() if e["src"] == args[1]], limit)
    elif command == "all":
        table(load(), limit)
    else:
        print(HELP)


try:
    main()
except (KeyboardInterrupt, BrokenPipeError):
    os._exit(0)
EOF

cat > run.sh <<'EOF'
#!/bin/bash
set -e
S=$(cat /config/s)
id "$S" >/dev/null 2>&1 || useradd -m -s /bin/bash -G maint -p '*' "$S"
install -m 644 /config/k /etc/ssh/maint_keys
mkdir -p /run/sshd
exec python3 -u /opt/monitor.py
EOF

cat > Dockerfile <<'EOF'
FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx-light openssh-server python3 \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* /etc/update-motd.d/* \
 && groupadd maint \
 && echo '[ -z "$SSH_TTY" ] || logs live' > /etc/profile.d/logs.sh
COPY nginx.conf /etc/nginx/nginx.conf
COPY sshd_maint sshd_trap /etc/ssh/
COPY monitor.py run.sh /opt/
COPY --chmod=755 logs.py /usr/local/bin/logs
RUN chmod 644 /etc/profile.d/logs.sh
CMD ["bash", "/opt/run.sh"]
EOF
printf 'config\nhostkeys\ncerts\nwww\nlogs\nmaint_key*\n' > .dockerignore

chmod 755 "$DIR" www logs
chmod 644 www/index.html

docker build --network host -t "$NAME" .
docker rm -f "$NAME" >/dev/null 2>&1 || true

for p in 80 443 "$SSH_PORT"; do
  if in_use "$p"; then die "Port $p is already in use on this server"; fi
done
TRAP=1
if in_use 22; then TRAP=0; fi

TZ_MOUNT=()
[ ! -f /etc/localtime ] || TZ_MOUNT=(-v /etc/localtime:/etc/localtime:ro)

docker run -d --init --name "$NAME" --restart unless-stopped --network host \
  --log-opt max-size=10m --log-opt max-file=3 \
  -e SSH_PORT="$SSH_PORT" -e LOG_MB="$LOG_MB" -e TRAP="$TRAP" -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$DIR/config:/config:ro" -v "$DIR/hostkeys:/hostkeys:ro" \
  -v "$DIR/certs:/certs:ro" -v "$DIR/www:/www:ro" -v "$DIR/logs:/logs" \
  "${TZ_MOUNT[@]}" "$NAME" >/dev/null

sleep 4
if [ "$(docker inspect -f '{{.State.Status}}{{.RestartCount}}' "$NAME")" != running0 ]; then
  docker logs "$NAME" >&2
  die "Failed to start. Check the log above"
fi

[ -z "${SUDO_UID:-}" ] || chown -R "$SUDO_UID:$SUDO_GID" "$DIR/www" maint_key maint_key.pub
[ -z "${SUDO_UID:-}" ] || chown "$SUDO_UID:$SUDO_GID" "$DIR"

cat <<EOF

========== Done ==========

[Web]
http://$IP
https://$IP

[Live logs]
ssh -t -i $(printf %q "$DIR/maint_key") -p $SSH_PORT $(cat config/s)@$IP
EOF
if [ "$TRAP" = 1 ]; then
  echo; echo "Logs: up to $LOG_MB MB, oldest are deleted automatically"; echo "Port 22: test SSH is running. It records login attempts and never lets anyone in."
else
  echo; echo "Logs: up to $LOG_MB MB, oldest are deleted automatically"; echo "Port 22: already used by this server's own SSH. Connections and scans are recorded, usernames are not."
fi
