# memhog: shows this runner's memory picture and the managed Postgres WAL slot,
# and on request starts a memory hog (a child process, or inside this process).
#   /            status (text)
#   /hog?mb=N&rate=R   child process allocates N MiB at R MiB/s, then holds
#   /inproc?mb=N&rate=R  this process (PID 1) allocates: its container dies
#   /write?mb=N        N MiB of rows into the database (WAL)
import http.server, os, subprocess, threading, time, urllib.parse, signal

START = time.time()
hogs = []  # dicts: pid, mb, rate, started, proc


def rd(p):
    try:
        with open(p) as f:
            return f.read().strip()
    except Exception as e:
        return "ERR %s" % e


def hog_body(mb, rate):
    chunks = []
    step = 16
    done = 0
    while done < mb:
        b = bytearray(step << 20)
        for i in range(0, len(b), 4096):
            b[i] = 1
        chunks.append(b)
        done += step
        time.sleep(step / float(rate))
    while True:
        time.sleep(3600)


def psql(sql):
    url = os.environ.get("DATABASE_URL", "")
    try:
        out = subprocess.run(["psql", url, "-At", "-F", " | ", "-c", sql], capture_output=True, text=True, timeout=120)
        return (out.stdout + out.stderr).strip()
    except Exception as e:
        return "ERR %s" % e


def status():
    L = ["time %s uptime %.0fs pid1-start %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() - START,
                                                 time.strftime("%H:%M:%S", time.gmtime(START)))]
    mi = dict(l.split(":", 1) for l in rd("/proc/meminfo").splitlines() if ":" in l)
    L.append("meminfo " + " ".join("%s=%s" % (k, mi.get(k, "?").strip()) for k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")))
    for f in ("memory.max", "memory.current", "memory.peak", "memory.swap.max", "memory.swap.current", "memory.swap.peak"):
        L.append("%s %s" % (f, rd("/sys/fs/cgroup/" + f)))
    L.append("memory.events " + rd("/sys/fs/cgroup/memory.events").replace("\n", ", "))
    L.append("cgroup " + rd("/proc/self/cgroup"))
    L.append("oom_score_adj " + rd("/proc/self/oom_score_adj"))
    L.append("vmstat " + " ".join(l for l in rd("/proc/vmstat").splitlines() if l.startswith(("oom_kill", "pswpin", "pswpout"))))
    L.append("swaps " + rd("/proc/swaps").replace("\n", " / "))
    for h in hogs:
        rc = h["proc"].poll()
        L.append("hog pid=%d mb=%d rate=%d started=%s rc=%s" % (h["pid"], h["mb"], h["rate"],
                 time.strftime("%H:%M:%S", time.gmtime(h["started"])), rc))
    L.append("db lsn " + psql("select pg_current_wal_lsn(), pg_walfile_name(pg_current_wal_lsn())"))
    L.append("db slots " + psql("select slot_name, slot_type, active, active_pid, restart_lsn, wal_status from pg_replication_slots"))
    L.append("db repl " + psql("select pid, application_name, state, sent_lsn, flush_lsn, backend_start from pg_stat_replication"))
    return "\n".join(L) + "\n"


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        mb, rate = int(q.get("mb", "0")), int(q.get("rate", "100"))
        if u.path == "/healthz":
            body = "ok\n"
        elif u.path == "/hog":
            p = subprocess.Popen(["python3", "-c", "import memhog_child"], env=dict(os.environ, HOG_MB=str(mb), HOG_RATE=str(rate), PYTHONPATH="/tmp"))
            hogs.append({"pid": p.pid, "mb": mb, "rate": rate, "started": time.time(), "proc": p})
            body = "hog %d started\n" % p.pid
        elif u.path == "/inproc":
            threading.Thread(target=hog_body, args=(mb, rate), daemon=True).start()
            body = "in-process hog started (pid %d)\n" % os.getpid()
        elif u.path == "/write":
            body = psql("create table if not exists memhog_w(x text); insert into memhog_w select repeat(md5(random()::text), 32) from generate_series(1, %d); select pg_size_pretty(pg_total_relation_size('memhog_w'))" % (mb * 1024)) + "\n"
        elif u.path == "/":
            body = status()
        else:
            self.send_response(404); self.end_headers(); return
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


with open("/tmp/memhog_child.py", "w") as f:
    f.write("import os, sys\nsys.path.insert(0, '/')\nfrom memhog import hog_body\nhog_body(int(os.environ['HOG_MB']), int(os.environ['HOG_RATE']))\n")

if __name__ == "__main__":
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
