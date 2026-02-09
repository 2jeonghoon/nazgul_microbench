#!/usr/bin/env python3
# run_experiments.py
import argparse
import csv
import os
import re
import statistics as stats
import subprocess
import time
import signal
import threading
from datetime import datetime
from pathlib import Path

RE_HEADER = re.compile(
    r"entries=(?P<entries>\d+)\s+total_ops=(?P<total>\d+)\s+flags=0x(?P<flags>[0-9a-fA-F]+)(?:\s+sqpoll_cpu=(?P<sqpoll_cpu>\d+))?"
)
RE_DONE = re.compile(
    r"done\.\s+submitted=(?P<submitted>\d+)\s+completed=(?P<completed>\d+)\s+ticks=(?P<ticks>\d+)"
)
RE_METRICS = re.compile(
    r"elapsed=(?P<elapsed>[0-9.]+)\s+sec,\s+throughput=(?P<thr>[0-9.]+)\s+ops/s,\s+max_backlog=(?P<mb>\d+)"
)
RE_SUBMIT_RATE_CSV = re.compile(
    r"^submit_rate_csv,(?P<interval>[0-9.]+),(?P<delta>\d+),(?P<rate>[0-9.]+),(?P<submitted>\d+),(?P<completed>\d+)$",
    re.MULTILINE,
)

# /usr/bin/time 포맷(있으면 측정)
TIME_FMT = "TIME_USER=%U TIME_SYS=%S TIME_ELAPSED=%e TIME_CPU=%P"


def parse_time_block(stderr_text: str):
    """
    /usr/bin/time -f TIME_FMT 가 stderr로 뱉는 라인을 파싱.
    """
    m_user = re.search(r"TIME_USER=([0-9.]+)", stderr_text)
    m_sys  = re.search(r"TIME_SYS=([0-9.]+)", stderr_text)
    m_elp  = re.search(r"TIME_ELAPSED=([0-9.]+)", stderr_text)
    m_cpu  = re.search(r"TIME_CPU=([0-9]+)%", stderr_text)

    if not (m_user and m_sys and m_elp and m_cpu):
        return None

    return {
        "time_user": float(m_user.group(1)),
        "time_sys": float(m_sys.group(1)),
        "time_elapsed_timecmd": float(m_elp.group(1)),
        "cpu_percent_timecmd": float(m_cpu.group(1)),
    }


def _read_proc_jiffies(pid: int):
    """
    return (utime_jiffies, stime_jiffies) from /proc/<pid>/stat
    """
    with open(f"/proc/{pid}/stat", "r") as f:
        s = f.read()
    # comm 필드 괄호 때문에 split 꼬임 방지
    after = s.rsplit(")", 1)[-1].strip()
    parts = after.split()
    # /proc/[pid]/stat: utime=14th, stime=15th (1-based, whole fields)
    # after ')' 기준(필드3부터 시작)으로는 utime index=11, stime index=12
    utime = int(parts[11])
    stime = int(parts[12])
    return utime, stime


def _find_child_pid(parent_pid: int, timeout_sec: float = 0.2) -> int | None:
    """
    Best-effort: read /proc/<pid>/task/<pid>/children and return first child.
    Useful when /usr/bin/time wraps the real command.
    """
    deadline = time.time() + timeout_sec
    path = f"/proc/{parent_pid}/task/{parent_pid}/children"
    while time.time() < deadline:
        try:
            with open(path, "r") as f:
                s = f.read().strip()
        except FileNotFoundError:
            return None
        if s:
            try:
                return int(s.split()[0])
            except ValueError:
                return None
        time.sleep(0.01)
    return None


def _cpu_percent_from_proc(pid: int, t0: float, j0, t1: float, j1):
    hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    cpu_time_sec = ((j1[0] - j0[0]) + (j1[1] - j0[1])) / float(hz)
    wall = max(1e-9, (t1 - t0))
    # 멀티코어면 100% 초과 가능 (pidstat/time의 %와 의미적으로 동일: "한 코어=100%")
    return 100.0 * cpu_time_sec / wall


def _cpu_user_sys_percent_from_proc(t0: float, j0, t1: float, j1):
    hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    wall = max(1e-9, (t1 - t0))
    user_sec = (j1[0] - j0[0]) / float(hz)
    sys_sec = (j1[1] - j0[1]) / float(hz)
    return (100.0 * user_sec / wall, 100.0 * sys_sec / wall)


def _start_pidstat(pid: int,
                   out_path: Path,
                   interval_sec: int = 1,
                   threads: bool = False,
                   command_name: str | None = None):
    """
    pidstat -u -h -p PID interval
    (짧은 실행이면 샘플이 0줄일 수 있지만 로그 파일은 남김)
    """
    cmd = ["pidstat", "-u", "-h"]
    if threads:
        cmd.append("-t")
    if command_name:
        cmd += ["-C", command_name, str(interval_sec)]
    else:
        cmd += ["-p", str(pid), str(interval_sec)]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    f = open(out_path, "w", encoding="utf-8")
    p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, text=True)
    return p, f, cmd


def _stop_pidstat(p: subprocess.Popen, f):
    try:
        if p and p.poll() is None:
            p.send_signal(signal.SIGINT)
            try:
                p.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                p.terminate()
                try:
                    p.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    p.kill()
    finally:
        try:
            if f:
                f.close()
        except Exception:
            pass


def _find_sqpoll_pid(app_pid: int) -> int | None:
    """
    Find SQPOLL kthread pid by matching comm like: iou-sqp-<app_pid>
    """
    target = f"iou-sqp-{app_pid}"
    try:
        for pid_str in os.listdir("/proc"):
            if not pid_str.isdigit():
                continue
            comm_path = f"/proc/{pid_str}/comm"
            try:
                with open(comm_path, "r") as f:
                    comm = f.read().strip()
            except FileNotFoundError:
                continue
            if comm == target:
                return int(pid_str)
    except FileNotFoundError:
        return None
    return None


def _start_procstat_sampler(pid: int, out_path: Path, interval_sec: float = 0.1):
    """
    Periodically sample /proc/<pid>/stat and write usr/sys% per interval.
    Logs CSV: ts_epoch,interval_sec,utime_delta,stime_delta,usr_pct,sys_pct
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    f = open(out_path, "w", encoding="utf-8")
    f.write("ts_epoch,interval_sec,utime_delta,stime_delta,usr_pct,sys_pct\n")
    f.flush()

    stop_event = threading.Event()

    def _worker():
        hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        last_t = time.time()
        try:
            last_j = _read_proc_jiffies(pid)
        except FileNotFoundError:
            return

        while not stop_event.wait(interval_sec):
            now_t = time.time()
            try:
                now_j = _read_proc_jiffies(pid)
            except FileNotFoundError:
                return

            dt = max(1e-9, now_t - last_t)
            du = now_j[0] - last_j[0]
            ds = now_j[1] - last_j[1]
            usr = 100.0 * (du / float(hz)) / dt
            sys = 100.0 * (ds / float(hz)) / dt
            f.write(f"{now_t:.6f},{dt:.6f},{du},{ds},{usr:.3f},{sys:.3f}\n")
            f.flush()
            last_t = now_t
            last_j = now_j

        # final sample on stop (best-effort)
        now_t = time.time()
        try:
            now_j = _read_proc_jiffies(pid)
        except FileNotFoundError:
            return
        dt = max(1e-9, now_t - last_t)
        du = now_j[0] - last_j[0]
        ds = now_j[1] - last_j[1]
        usr = 100.0 * (du / float(hz)) / dt
        sys = 100.0 * (ds / float(hz)) / dt
        f.write(f"{now_t:.6f},{dt:.6f},{du},{ds},{usr:.3f},{sys:.3f}\n")
        f.flush()

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return stop_event, t, f


def run_once(bin_path: str,
             entries: int,
             total_ops: int,
             sqpoll_cpu: int | None,
             app_cpu: int | None,
             measure_cpu_timecmd: bool,
             pidstat_enable: bool,
             pidstat_interval: float,
             pidstat_threads: bool,
             pidstat_log_path: Path,
             pidstat_command_name: str | None,
             pidstat_sqpoll_enable: bool,
             pidstat_sqpoll_command: str | None,
             pidstat_sqpoll_by_pid: bool,
             pidstat_sqpoll_log_path: Path,
             procstat_enable: bool,
             procstat_interval: float,
             procstat_log_path: Path):
    """
    tick_submit_batch argv: <entries> <total_ops>
    """
    base_cmd = [bin_path, str(entries), str(total_ops)]
    if sqpoll_cpu is not None:
        base_cmd.append(str(sqpoll_cpu))

    # (옵션) /usr/bin/time 래핑
    cmd = base_cmd
    time_wrapped = False
    if measure_cpu_timecmd:
        time_bin = "/usr/bin/time"
        if os.path.exists(time_bin) and os.access(time_bin, os.X_OK):
            cmd = [time_bin, "-f", TIME_FMT] + base_cmd
            time_wrapped = True
        else:
            measure_cpu_timecmd = False

    # (옵션) 앱 프로세스 CPU pinning
    if app_cpu is not None:
        cmd = ["taskset", "-c", str(app_cpu)] + cmd

    # Popen으로 실행 (pid 얻어서 pidstat 붙이기 위함)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    pid = proc.pid
    target_pid = pid
    if time_wrapped:
        child = _find_child_pid(pid)
        if child is not None:
            target_pid = child

    # /proc 기반 CPU 측정 시작
    t0 = time.time()
    try:
        j0 = _read_proc_jiffies(target_pid)
    except FileNotFoundError:
        j0 = (0, 0)

    # (옵션) pidstat 시작 (로그 목적)
    ps_proc = None
    ps_f = None
    ps_cmd = None
    if pidstat_enable:
        try:
            ps_proc, ps_f, ps_cmd = _start_pidstat(
                target_pid,
                pidstat_log_path,
                pidstat_interval,
                pidstat_threads,
                pidstat_command_name,
            )
        except FileNotFoundError:
            # pidstat 없으면 그냥 비활성
            pidstat_enable = False

    # (옵션) SQPOLL kthread pidstat (-C iou-sqp)
    ps_sqp_proc = None
    ps_sqp_f = None
    if pidstat_sqpoll_enable:
        try:
            if pidstat_sqpoll_by_pid:
                sqp_pid = _find_sqpoll_pid(target_pid)
                if sqp_pid is not None:
                    ps_sqp_proc, ps_sqp_f, _ = _start_pidstat(
                        sqp_pid,
                        pidstat_sqpoll_log_path,
                        pidstat_interval,
                        False,
                        None,
                    )
            elif pidstat_sqpoll_command:
                ps_sqp_proc, ps_sqp_f, _ = _start_pidstat(
                    target_pid,
                    pidstat_sqpoll_log_path,
                    pidstat_interval,
                    False,
                    pidstat_sqpoll_command,
                )
        except FileNotFoundError:
            pidstat_sqpoll_enable = False

    # (옵션) /proc 기반 주기 샘플러 (짧은 실행 대응)
    procstat_stop = None
    procstat_thread = None
    procstat_f = None
    if procstat_enable:
        try:
            procstat_stop, procstat_thread, procstat_f = _start_procstat_sampler(
                target_pid, procstat_log_path, procstat_interval
            )
        except Exception:
            procstat_enable = False

    out, err = proc.communicate()

    # pidstat 종료
    if pidstat_enable and ps_proc is not None:
        _stop_pidstat(ps_proc, ps_f)
    if pidstat_sqpoll_enable and ps_sqp_proc is not None:
        _stop_pidstat(ps_sqp_proc, ps_sqp_f)
    if procstat_enable and procstat_stop is not None:
        procstat_stop.set()
        procstat_thread.join(timeout=1.0)
        try:
            if procstat_f:
                procstat_f.close()
        except Exception:
            pass

    # /proc 기반 CPU 측정 종료
    t1 = time.time()
    try:
        j1 = _read_proc_jiffies(target_pid)
    except FileNotFoundError:
        j1 = j0

    if proc.returncode != 0:
        raise RuntimeError(
            f"run failed (rc={proc.returncode})\n"
            f"cmd: {' '.join(cmd)}\n"
            f"stdout:\n{out}\n"
            f"stderr:\n{err}\n"
        )

    parsed = {}

    mh = RE_HEADER.search(out or "")
    if mh:
        parsed.update({
            "entries": int(mh.group("entries")),
            "total_ops": int(mh.group("total")),
            "flags_hex": mh.group("flags"),
        })
        if mh.group("sqpoll_cpu") is not None:
            parsed["sqpoll_cpu"] = int(mh.group("sqpoll_cpu"))

    md = RE_DONE.search(out or "")
    if md:
        parsed.update({
            "submitted": int(md.group("submitted")),
            "completed": int(md.group("completed")),
            "ticks": int(md.group("ticks")),
        })

    mm = RE_METRICS.search(out or "")
    if mm:
        parsed.update({
            "elapsed_sec": float(mm.group("elapsed")),
            "throughput_ops": float(mm.group("thr")),
            "max_backlog": int(mm.group("mb")),
        })

    # /usr/bin/time 기반 CPU 측정치 (있는 경우)
    if measure_cpu_timecmd and time_wrapped:
        tinfo = parse_time_block(err or "")
        if tinfo:
            parsed.update(tinfo)

    # /proc 기반 CPU% (짧은 실행도 OK)
    parsed["cpu_percent_proc"] = float(_cpu_percent_from_proc(pid, t0, j0, t1, j1))
    cpu_user_pct, cpu_sys_pct = _cpu_user_sys_percent_from_proc(t0, j0, t1, j1)
    parsed["cpu_user_percent_proc"] = float(cpu_user_pct)
    parsed["cpu_sys_percent_proc"] = float(cpu_sys_pct)

    # submit_rate 요약 (submit_rate_csv 라인 기반)
    submit_rates = []
    for m in RE_SUBMIT_RATE_CSV.finditer(out or ""):
        try:
            delta = int(m.group("delta"))
            rate = float(m.group("rate"))
        except ValueError:
            continue
        if delta > 0 and rate > 0.0:
            submit_rates.append(rate)
    if submit_rates:
        sr_m, sr_s = mean_std(submit_rates)
        parsed["submit_rate_mean"] = sr_m
        parsed["submit_rate_std"] = sr_s
        parsed["submit_rate_samples"] = len(submit_rates)

    # 필수값 체크
    required = ["elapsed_sec", "throughput_ops", "max_backlog", "ticks"]
    for k in required:
        if k not in parsed:
            raise RuntimeError(
                f"parse failed: missing {k}\nstdout:\n{out}\nstderr:\n{err}\n"
            )

    return out or "", err or "", parsed


def mean_std(xs):
    if not xs:
        return (0.0, 0.0)
    if len(xs) == 1:
        return (float(xs[0]), 0.0)
    return (float(stats.mean(xs)), float(stats.pstdev(xs)))

def _fmt_num(x):
    if x == "" or x is None:
        return ""
    if isinstance(x, int):
        return f"{x}"
    if isinstance(x, float):
        return f"{x:.6f}"
    return str(x)

def _print_and_save_summary(out_dir: Path, summary_rows: list[dict]):
    if not summary_rows:
        return

    headers = [
        "entries", "n",
        "throughput_mean", "throughput_std",
        "elapsed_mean", "elapsed_std",
        "max_backlog_mean", "max_backlog_std",
        "ticks_mean", "ticks_std",
        "submit_rate_mean", "submit_rate_std",
        "cpu_percent_timecmd_mean", "cpu_percent_timecmd_std",
        "cpu_percent_proc_mean", "cpu_percent_proc_std",
    ]

    # compute column widths
    cols = {h: len(h) for h in headers}
    for row in summary_rows:
        for h in headers:
            cols[h] = max(cols[h], len(_fmt_num(row.get(h, ""))))

    def _line(row_vals):
        parts = []
        for h, v in zip(headers, row_vals):
            parts.append(str(v).rjust(cols[h]))
        return "  ".join(parts)

    lines = []
    lines.append(_line(headers))
    lines.append(_line(["-" * cols[h] for h in headers]))
    for row in summary_rows:
        row_vals = [_fmt_num(row.get(h, "")) for h in headers]
        lines.append(_line(row_vals))

    table = "\n".join(lines)
    print("[+] summary (per entries):")
    print(table)

    summary_txt = out_dir / "summary_table.txt"
    with open(summary_txt, "w", encoding="utf-8") as f:
        f.write(table)
        f.write("\n")
    print(f"[+] wrote: {summary_txt}")

def run_reset_cache_and_swap(script_path: str):
    """
    Run reset_cache_and_swap.sh before each experiment run.
    """
    if not os.path.exists(script_path):
        raise RuntimeError(f"reset script not found: {script_path}")
    if not os.access(script_path, os.X_OK):
        raise RuntimeError(f"reset script is not executable: {script_path}")
    subprocess.run([script_path], check=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="./tick_submit_batch",
                    help="path to tick_submit_batch binary (default: ./tick_submit_batch)")
    ap.add_argument("--entries", required=True,
                    help="comma-separated SQ entries list, e.g., 128,256,512")
    ap.add_argument("--total_ops", type=int, required=True,
                    help="total ops per run (required)")
    ap.add_argument("--repeats", type=int, default=10)
    ap.add_argument("--tag", default="exp")
    ap.add_argument("--outdir", default="results")

    # 기존: /usr/bin/time 기반
    ap.add_argument("--measure_cpu", action="store_true",
                    help="use /usr/bin/time to record CPU%%, user/sys time")

    # 추가: pidstat 기반 로그 남기기
    ap.add_argument("--pidstat", action="store_true",
                    help="write pidstat CPU log per run (to a file)")
    ap.add_argument("--pidstat_interval", type=int, default=1,
                    help="pidstat sample interval in seconds (default: 1)")
    ap.add_argument("--pidstat_threads", action="store_true",
                    help="pidstat per-thread (-t)")
    ap.add_argument("--pidstat_by_command", action="store_true",
                    help="use pidstat -C <command> instead of -p <pid>")
    ap.add_argument("--pidstat_command", default="",
                    help="command name for pidstat -C (default: basename of --bin)")
    ap.add_argument("--pidstat_sqpoll", action="store_true",
                    help="also record SQPOLL kthread via pidstat -C (default: iou-sqp)")
    ap.add_argument("--pidstat_sqpoll_command", default="iou-sqp",
                    help="command name for SQPOLL kthread (default: iou-sqp)")
    ap.add_argument("--pidstat_sqpoll_by_pid", action="store_true",
                    help="record SQPOLL kthread by PID (matches comm iou-sqp-<app_pid>)")
    ap.add_argument("--app_cpu", type=int, default=None,
                    help="pin app process to CPU core (uses taskset -c)")
    ap.add_argument("--sqpoll_cpu", type=int, default=None,
                    help="pin SQPOLL thread to CPU core (passed to tick_submit_batch)")
    # 추가: /proc 기반 주기 샘플러 (usr/sys%)
    ap.add_argument("--procstat", action="store_true",
                    help="write /proc-based per-interval usr/sys%% log per run")
    ap.add_argument("--procstat_interval", type=float, default=0.1,
                    help="procstat sample interval in seconds (default: 0.1)")

    args = ap.parse_args()

    entries_list = [int(x.strip()) for x in args.entries.split(",") if x.strip()]
    if not entries_list:
        raise SystemExit("empty --entries")

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.outdir) / f"{ts}_{args.tag}"
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[+] writing to: {out_dir}")

    # per-run records
    rows = []

    run_idx = 0
    for e in entries_list:
        for r in range(args.repeats):
            run_idx += 1
            print(f"[{run_idx}] entries={e} total_ops={args.total_ops} repeat={r+1}/{args.repeats}")

            # reset cache/swap before each run
            run_reset_cache_and_swap("./reset_cache_and_swap.sh")

            # pidstat 로그 파일 경로
            pidstat_log = out_dir / f"run_entries{e}_total{args.total_ops}_rep{r+1}.pidstat.log"
            # procstat 로그 파일 경로
            procstat_log = out_dir / f"run_entries{e}_total{args.total_ops}_rep{r+1}.procstat.csv"

            pidstat_interval = max(1, int(args.pidstat_interval))
            pidstat_command_name = None
            if args.pidstat_by_command:
                cmd_name = args.pidstat_command.strip() or os.path.basename(args.bin)
                # pidstat -C matches comm (15-char limit), so truncate to avoid miss
                pidstat_command_name = cmd_name[:15]

            out, err, parsed = run_once(
                args.bin, e, args.total_ops,
                sqpoll_cpu=args.sqpoll_cpu,
                app_cpu=args.app_cpu,
                measure_cpu_timecmd=args.measure_cpu,
                pidstat_enable=args.pidstat,
                pidstat_interval=pidstat_interval,
                pidstat_threads=args.pidstat_threads,
                pidstat_log_path=pidstat_log,
                pidstat_command_name=pidstat_command_name,
                pidstat_sqpoll_enable=args.pidstat_sqpoll,
                pidstat_sqpoll_command=args.pidstat_sqpoll_command.strip()[:15] if args.pidstat_sqpoll else None,
                pidstat_sqpoll_by_pid=args.pidstat_sqpoll_by_pid,
                pidstat_sqpoll_log_path=out_dir / f"run_entries{e}_total{args.total_ops}_rep{r+1}.sqpoll.pidstat.log",
                procstat_enable=args.procstat,
                procstat_interval=args.procstat_interval,
                procstat_log_path=procstat_log,
            )

            # write raw logs
            log_path = out_dir / f"run_entries{e}_total{args.total_ops}_rep{r+1}.log"
            with open(log_path, "w", encoding="utf-8") as f:
                f.write("=== STDOUT ===\n")
                f.write(out)
                f.write("\n=== STDERR ===\n")
                f.write(err)

            parsed_row = {
                "tag": args.tag,
                "entries": e,
                "total_ops": parsed.get("total_ops", args.total_ops),
                "repeat": r + 1,
                "throughput_ops": parsed["throughput_ops"],
                "elapsed_sec": parsed["elapsed_sec"],
                "max_backlog": parsed["max_backlog"],
                "ticks": parsed["ticks"],
                "submit_rate_mean": parsed.get("submit_rate_mean", ""),
                "submit_rate_std": parsed.get("submit_rate_std", ""),
                "submit_rate_samples": parsed.get("submit_rate_samples", ""),
                "sqpoll_cpu": parsed.get("sqpoll_cpu", ""),
                "app_cpu": args.app_cpu if args.app_cpu is not None else "",

                # CPU (항상 채움: /proc)
                "cpu_percent_proc": parsed.get("cpu_percent_proc", ""),
                "cpu_user_percent_proc": parsed.get("cpu_user_percent_proc", ""),
                "cpu_sys_percent_proc": parsed.get("cpu_sys_percent_proc", ""),

                # CPU (/usr/bin/time 옵션일 때만 채움)
                "cpu_percent_timecmd": parsed.get("cpu_percent_timecmd", ""),
                "time_user": parsed.get("time_user", ""),
                "time_sys": parsed.get("time_sys", ""),

                # pidstat 로그 파일 경로(추적용)
                "pidstat_log": str(pidstat_log) if args.pidstat else "",
                "pidstat_sqpoll_log": str(out_dir / f"run_entries{e}_total{args.total_ops}_rep{r+1}.sqpoll.pidstat.log")
                if args.pidstat_sqpoll else "",
                # procstat 로그 파일 경로(추적용)
                "procstat_log": str(procstat_log) if args.procstat else "",
            }
            rows.append(parsed_row)

    # write per-run csv
    per_run_csv = out_dir / "per_run.csv"
    with open(per_run_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    # aggregate by (entries, total_ops)
    by_key = {}
    for row in rows:
        key = (row["entries"], row["total_ops"])
        by_key.setdefault(key, []).append(row)

    summary_rows = []
    for (e, total_ops), items in sorted(by_key.items()):
        thr = [x["throughput_ops"] for x in items]
        elp = [x["elapsed_sec"] for x in items]
        mb  = [x["max_backlog"] for x in items]
        tks = [x["ticks"] for x in items]

        thr_m, thr_s = mean_std(thr)
        elp_m, elp_s = mean_std(elp)
        mb_m,  mb_s  = mean_std(mb)
        tk_m,  tk_s  = mean_std(tks)

        cpu_proc_vals = [x["cpu_percent_proc"] for x in items if isinstance(x.get("cpu_percent_proc", None), (int, float))]
        cpu_proc_m, cpu_proc_s = mean_std(cpu_proc_vals) if cpu_proc_vals else ("", "")
        cpu_user_vals = [x["cpu_user_percent_proc"] for x in items if isinstance(x.get("cpu_user_percent_proc", None), (int, float))]
        cpu_user_m, cpu_user_s = mean_std(cpu_user_vals) if cpu_user_vals else ("", "")
        cpu_sys_vals = [x["cpu_sys_percent_proc"] for x in items if isinstance(x.get("cpu_sys_percent_proc", None), (int, float))]
        cpu_sys_m, cpu_sys_s = mean_std(cpu_sys_vals) if cpu_sys_vals else ("", "")

        cpu_time_vals = [x["cpu_percent_timecmd"] for x in items if isinstance(x.get("cpu_percent_timecmd", None), (int, float))]
        cpu_time_m, cpu_time_s = mean_std(cpu_time_vals) if cpu_time_vals else ("", "")

        submit_rate_vals = [x["submit_rate_mean"] for x in items if isinstance(x.get("submit_rate_mean", None), (int, float))]
        submit_rate_m, submit_rate_s = mean_std(submit_rate_vals) if submit_rate_vals else ("", "")

        summary_rows.append({
            "tag": args.tag,
            "entries": e,
            "total_ops": total_ops,
            "n": len(items),
            "throughput_mean": thr_m,
            "throughput_std": thr_s,
            "elapsed_mean": elp_m,
            "elapsed_std": elp_s,
            "max_backlog_mean": mb_m,
            "max_backlog_std": mb_s,
            "ticks_mean": tk_m,
            "ticks_std": tk_s,
            "submit_rate_mean": submit_rate_m,
            "submit_rate_std": submit_rate_s,

            # 집계 CPU%
            "cpu_percent_proc_mean": cpu_proc_m,
            "cpu_percent_proc_std": cpu_proc_s,
            "cpu_user_percent_proc_mean": cpu_user_m,
            "cpu_user_percent_proc_std": cpu_user_s,
            "cpu_sys_percent_proc_mean": cpu_sys_m,
            "cpu_sys_percent_proc_std": cpu_sys_s,
            "cpu_percent_timecmd_mean": cpu_time_m,
            "cpu_percent_timecmd_std": cpu_time_s,
        })

    summary_csv = out_dir / "summary.csv"
    with open(summary_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        w.writeheader()
        w.writerows(summary_rows)

    print(f"[+] wrote: {per_run_csv}")
    print(f"[+] wrote: {summary_csv}")
    _print_and_save_summary(out_dir, summary_rows)


if __name__ == "__main__":
    main()
