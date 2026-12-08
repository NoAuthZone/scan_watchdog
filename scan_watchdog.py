#!/usr/bin/env python3
"""
scan_watchdog.py - haelt den Mac wach, solange FalconEye / Flowtrace / Coderaster / hatch
(oder andere per Regel definierte Dienste) laufen, und protokolliert, welche Ressourcen
dabei genutzt werden.

  * REGELN je Dienst: Name, Suchmuster, Ausschluesse, "wach halten" ja/nein
    - Standardregeln stehen unten in DEFAULT_RULES (hier im Code)
    - werden beim ersten Start nach rules.json kopiert und koennen dann im Dashboard
      (Reiter "Regeln") oder direkt in der Datei bearbeitet werden
    - Aenderungen werden vom laufenden Watchdog automatisch neu geladen
  * verhindert Ruhezustand per `caffeinate` NUR solange ein Dienst mit "wach halten" laeuft
  * misst je Dienst (Regel, inkl. Kindprozesse): exakte CPU-Zeit, Speicher-Footprint wie in der
    Aktivitaetsanzeige, Disk-I/O (alles per proc_pid_rusage, ohne sudo)
  * misst Kerne: Auslastung je logischem Kern (E-/P-Kerne), wie viele Kerne aktiv sind
  * misst Temperaturen (SoC-Die, Batterie, SSD) ueber die IOKit-Sensoren + thermischen Druck
  * liest Ollama aus (nur lesend): Version, geladene Modelle mit GPU-Anteil und Kontext,
    Server-Einstellungen (aus ~/.ollama/logs/server.log), Anfragen und Antwortzeiten
  * findet auch zusaetzliche Ollama-Server, die Tools wie Coderaster auf eigenen Ports starten,
    samt deren Runner-Prozessen (Kontext, Parallelitaet) und Einstellungen
  * misst System: GPU-Auslastung + GPU-Speicher (Apple Silicon), RAM, Memory Pressure,
    Swap, Load, Strom (AC/Akku), Deckel zu/offen
  * erkennt, wenn der Mac trotzdem geschlafen hat, und holt den Grund aus `pmset -g log`
  * schreibt CSV (Messwerte) + Event-Log + Zusammenfassung beim Beenden (Strg+C)
  * optional Web-Dashboard (nur 127.0.0.1): Live-Aktualisierung per Server-Sent Events ohne
    Neuladen, Dienste-Tabelle, Kern-Heatmap, Temperatur, Event-Log und Regel-Editor
  * Laufzeit-Protokoll laeufe.jsonl / laeufe.csv (wird ueber alle Sitzungen fortgeschrieben):
    je Dienst-Lauf Start, Ende, Dauer, CPU Ø/max/Kernstunden, RAM Ø/max, Disk, Temperatur,
    GPU, Memory Pressure, Schlafphasen, Ollama-Modelle - laeuft ein Dienst ueber einen
    Watchdog-Neustart hinweg, wird derselbe Lauf fortgesetzt
  * Diagnose-Log diagnose-<sitzung>.log (--log-level debug|info|warn): Regelzuordnungen,
    Ollama-Suche, Dauer jeder Messung, Fehler von Hilfsprogrammen

Nur Python-Standardbibliothek. Gedacht fuer macOS (Apple Silicon).

Beispiele:
  python3 scan_watchdog.py --web               # Watchdog + Dashboard (http://127.0.0.1:8765)
  python3 scan_watchdog.py                     # nur Watchdog im Terminal
  python3 scan_watchdog.py --serve             # nur Dashboard (alte Logs, Regeln bearbeiten)
  python3 scan_watchdog.py --list-rules        # aktive Regeln + Pfad der rules.json zeigen
  python3 scan_watchdog.py --reset-rules       # rules.json auf DEFAULT_RULES zuruecksetzen
  python3 scan_watchdog.py --no-caffeinate     # nur beobachten (Ursachenforschung)
  python3 scan_watchdog.py --exit-when-done    # beenden, sobald alle Dienste fertig sind
  python3 scan_watchdog.py --once              # einmaliger Schnappschuss
"""

import argparse
import csv
import datetime as dt
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

VERSION = "1.7"

# =============================================================================
#  STANDARD-REGELN - hier wird festgelegt, wonach gesucht wird.
#
#  Jede Regel beschreibt einen Dienst:
#    name         Anzeigename (eindeutig)
#    muster       Liste von Suchmustern fuer die Kommandozeile eines Prozesses.
#                 Normal = Teilstring, Gross-/Kleinschreibung egal.
#                 Mit Praefix "re:" = regulaerer Ausdruck, z. B. "re:\\bflowtrace(\\.py)?\\b"
#    ausschluss   Muster wie oben - passt eines, zaehlt der Prozess NICHT zur Regel
#    wach_halten  True = solange der Dienst laeuft, geht der Mac nicht schlafen
#    aktiv        False = Regel wird ignoriert
#
#  Reihenfolge zaehlt: die erste passende Regel gewinnt. Kindprozesse erben die Regel
#  ihres Elternprozesses, wenn sie nicht selbst zu einer Regel passen.
#
#  Beim ersten Start wird diese Liste nach rules.json kopiert. Danach gilt rules.json
#  (Dashboard -> Reiter "Regeln"). --reset-rules stellt diese Standards wieder her.
# =============================================================================
DEFAULT_RULES = [
    {"name": "FalconEye", "muster": ["falconeye"], "ausschluss": [],
     "wach_halten": True, "aktiv": True},
    {"name": "Flowtrace", "muster": ["flowtrace"], "ausschluss": [],
     "wach_halten": True, "aktiv": True},
    {"name": "Coderaster", "muster": ["coderaster"], "ausschluss": [],
     "wach_halten": True, "aktiv": True},
    # bewusst nicht nur "hatch": das wuerde auch das Python-Build-Tool Hatch treffen
    {"name": "hatch", "muster": ["hatch_dataroom", "hatch-dataroom", "hatch.dataroom"],
     "ausschluss": [], "wach_halten": True, "aktiv": True},
    # LLM-Backend wird mitgemessen, haelt den Mac aber nicht selbst wach
    {"name": "LLM-Backend",
     "muster": ["ollama", "llama-server", "llama_server", "lm studio", "lmstudio",
                "mlx_lm", "mlx-lm", "vllm", "koboldcpp"],
     "ausschluss": [], "wach_halten": False, "aktiv": True},
]

# Prozesse, deren Kommandozeile eines dieser Muster enthaelt, werden nie gezaehlt
# (Editoren, Pager usw., die nur eine Datei mit passendem Namen offen haben).
DEFAULT_GLOBAL_EXCLUDES = [
    "scan_watchdog", "caffeinate", "grep ", "tail ", "less ", "vim ", "nvim ", "nano ",
    "code helper", "visual studio code", "cursor helper", "/applications/cursor",
    "pycharm", "finder", "quick look", "mdworker", "spotlight",
]

DEFAULT_RULES_PATH = Path.home() / "Library/Application Support/scan_watchdog/rules.json"
DEFAULT_LOGDIR = Path.home() / "Library/Logs/scan_watchdog"

ENV_C = {**os.environ, "LC_ALL": "C", "LANG": "C"}
IS_MAC = sys.platform == "darwin"


# --------------------------------------------------------------------------- Hilfen

def run(cmd, timeout=5, shell=False):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env=ENV_C, shell=shell)
        if r.returncode != 0 and r.stderr.strip():
            DIAG.debug(f"Hilfsprogramm {cmd if shell else cmd[0]} rc={r.returncode}: "
                       f"{r.stderr.strip()[:200]}")
        return r.stdout or ""
    except Exception as e:
        DIAG.debug(f"Hilfsprogramm {cmd if shell else cmd[0]} fehlgeschlagen: {e}")
        return ""


def fnum(s):
    try:
        return float(str(s).replace(",", "."))
    except ValueError:
        return 0.0


def gb(mb):
    return "-" if mb is None else f"{mb / 1024:.1f}G"


def now_str():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def short_name(cmd):
    """'python3 /x/y/falconeye.py scan ...' -> 'falconeye.py'"""
    parts = cmd.split()
    if not parts:
        return "?"
    first = os.path.basename(parts[0])
    if first.lower().startswith(("python", "node", "java", "ruby", "perl")) and len(parts) > 1:
        for p in parts[1:]:
            if not p.startswith("-"):
                return os.path.basename(p)[:40]
    return first[:40]


# --------------------------------------------------------------------------- Diagnose-Log

LOG_LEVELS = {"debug": 10, "info": 20, "warn": 30}


class DiagLog:
    """Diagnose-Log mit Stufen. Schreibt nach diagnose-<sitzung>.log (rotiert bei 20 MB).
    DEBUG: Regelzuordnungen, Ollama-Suche, Messzeiten, Fehler von Hilfsprogrammen
    INFO:  alle Ereignisse   WARN: Warnungen"""

    def __init__(self):
        self.path = None
        self.level = LOG_LEVELS["debug"]
        self.lock = threading.Lock()
        self.f = None
        self.max_bytes = 20 * 1024 * 1024

    def configure(self, path, level="debug"):
        self.path = Path(path)
        self.level = LOG_LEVELS.get(level, 10)
        self.f = open(self.path, "a", encoding="utf-8")

    def _write(self, lvl, msg):
        if self.f is None or LOG_LEVELS[lvl] < self.level:
            return
        ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        line = f"{ts} {lvl.upper():<5} {msg}\n"
        with self.lock:
            try:
                self.f.write(line)
                self.f.flush()
                if self.f.tell() > self.max_bytes:
                    self.f.close()
                    os.replace(self.path, self.path.with_suffix(".log.1"))
                    self.f = open(self.path, "a", encoding="utf-8")
            except (OSError, ValueError):
                pass

    def debug(self, msg):
        self._write("debug", msg)

    def info(self, msg):
        self._write("info", msg)

    def warn(self, msg):
        self._write("warn", msg)

    def close(self):
        with self.lock:
            if self.f:
                self.f.close()
                self.f = None


DIAG = DiagLog()   # bis configure() aufgerufen wird, schreibt er nichts
RUNS = {"tracker": None}   # laufender RunTracker (fuer das Dashboard)


# --------------------------------------------------------------------------- Laufzeit-Protokoll

def etime_s(etime):
    """ps-etime '[[dd-]hh:]mm:ss' -> Sekunden"""
    try:
        days, _, rest = etime.rpartition("-")
        parts = [int(x) for x in rest.split(":")]
        while len(parts) < 3:
            parts.insert(0, 0)
        return (int(days) if days else 0) * 86400 + parts[0] * 3600 + parts[1] * 60 + parts[2]
    except ValueError:
        return 0


def human_duration(s):
    s = int(round(s))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60:02d} s"
    return f"{s // 3600} h {s % 3600 // 60:02d} min"


PRESSURE_RANK = {"normal": 0, "WARN": 1, "KRITISCH": 2}
THERM_RANK = {"ok": 0, "maessig": 1, "hoch": 2, "kritisch": 3}


class RunTracker:
    """Ein 'Lauf' = Zeitraum, in dem eine Regel (Dienst) mindestens einen Prozess hat.
    Beim Ende wird ein Eintrag an laeufe.jsonl und laeufe.csv ANGEHAENGT - ueber alle
    Sitzungen hinweg, zur spaeteren Auswertung. laeufe-aktiv.json haelt laufende Eintraege
    vor, damit sie nach einem Absturz des Watchdogs nachgetragen werden koennen."""

    FIELDS = ["dienst", "start", "ende", "dauer_s", "dauer", "status", "vor_watchdog_gestartet",
              "beobachtet_s", "prozesse_max", "cpu_avg_pct", "cpu_max_pct", "cpu_kernstunden",
              "ram_avg_mb", "ram_max_mb", "rss_max_mb", "disk_gelesen_mb", "disk_geschrieben_mb",
              "soc_temp_max", "gpu_avg_pct", "gpu_max_pct", "mem_pressure_max", "swap_max_mb",
              "thermik_max", "schlafphasen", "geschlafen_min", "ollama_modelle", "befehl", "pids",
              "sitzung", "rechner", "watchdog_version"]

    def __init__(self, logdir, session, interval, meta, log_event):
        self.dir = Path(logdir)
        self.jsonl = self.dir / "laeufe.jsonl"
        self.csv = self.dir / "laeufe.csv"
        self.ckpt = self.dir / "laeufe-aktiv.json"
        self.session = session
        self.interval = interval
        self.meta = meta
        self.event = log_event
        self.active = {}
        self.started = time.time()
        self._last_ckpt = 0.0
        self.lock = threading.Lock()
        self.recovered = self._recover()

    # ---- offene Laeufe aus der letzten Sitzung (Watchdog beendet oder abgestuerzt)
    def _recover(self):
        self.pending = []
        if not self.ckpt.exists():
            return 0
        try:
            data = json.loads(self.ckpt.read_text(encoding="utf-8"))
            self.pending = [r for r in data.get("laeufe", []) if isinstance(r, dict) and r.get("dienst")]
        except (OSError, ValueError) as e:
            DIAG.warn(f"laeufe-aktiv.json nicht lesbar: {e}")
        return len(self.pending)

    def _resolve_pending(self, roots, procs):
        """Laeuft der Prozess eines offenen Laufs noch -> fortsetzen, sonst abschliessen."""
        for r in self.pending:
            name = r["dienst"]
            still = any(pid in procs and roots.get(pid) == name for pid in r.get("pids", []))
            if still and name not in self.active:
                r["fortgesetzt"] = r.get("fortgesetzt", 0) + 1
                r.pop("pausiert", None)
                self.active[name] = r
                self.event(f"Lauf fortgesetzt: {name} (läuft seit {r['start']})")
            else:
                r["ende"] = r.get("zuletzt") or r.get("start")
                st = ("beendet, während der Watchdog aus war" if r.get("pausiert")
                      else "unterbrochen (Watchdog nicht sauber beendet)")
                rec = self._finalize(r, st)
                self.event(f"Lauf nachgetragen ({st}): {name} · {rec['dauer']}")
        self.pending = []

    # ---- pro Messung
    def update(self, dt_s, tools, roots, procs, sysv, models, slept_min):
        now = now_str()
        now_t = time.time()
        dt_s = max(0.0, min(dt_s, self.interval * 3))
        if self.pending:
            self._resolve_pending(roots, procs)
        running = {n for n, v in tools.items() if v.get("n")}
        for name in running:
            v = tools[name]
            my_roots = [pid for pid, n in roots.items() if n == name and pid in procs]
            r = self.active.get(name)
            if r is None:
                ages = [etime_s(procs[p]["etime"]) for p in my_roots] or [0]
                age = max(ages)
                start_t = now_t - age
                r = self.active[name] = {
                    "dienst": name, "start": dt.datetime.fromtimestamp(start_t).strftime("%Y-%m-%d %H:%M:%S"),
                    "start_t": start_t,
                    "vor_watchdog_gestartet": start_t < self.started - self.interval,
                    "beobachtet_s": 0.0, "n": 0, "prozesse_max": 0, "cpu_sum": 0.0, "cpu_max": 0.0,
                    "kern_s": 0.0, "ram_sum": 0.0, "ram_max": 0.0, "rss_max": 0.0, "rd_mb": 0.0,
                    "wr_mb": 0.0, "soc_max": None, "gpu_sum": 0.0, "gpu_n": 0, "gpu_max": None,
                    "pressure": 0, "swap_max": None, "therm": 0, "sleeps": 0, "slept_min": 0.0,
                    "models": [], "befehl": procs[my_roots[0]]["cmd"][:300] if my_roots else "",
                    "pids": [], "zuletzt": now}
                DIAG.info(f"Lauf beginnt: {name} (Start {r['start']}"
                          + (", schon vor dem Watchdog gestartet" if r["vor_watchdog_gestartet"] else "") + ")")
            for p in my_roots:
                if p not in r["pids"] and len(r["pids"]) < 20:
                    r["pids"].append(p)
            cpu, ram = float(v.get("cpu", 0)), float(v.get("ram", 0))
            r["n"] += 1
            r["beobachtet_s"] += dt_s
            r["prozesse_max"] = max(r["prozesse_max"], int(v.get("n", 0)))
            r["cpu_sum"] += cpu
            r["cpu_max"] = max(r["cpu_max"], cpu)
            r["kern_s"] += cpu / 100 * dt_s
            r["ram_sum"] += ram
            r["ram_max"] = max(r["ram_max"], ram)
            r["rss_max"] = max(r["rss_max"], float(v.get("rss", ram)))
            r["rd_mb"] += float(v.get("rd", 0)) * dt_s
            r["wr_mb"] += float(v.get("wr", 0)) * dt_s
            if sysv.get("soc") is not None:
                r["soc_max"] = max(r["soc_max"] or 0, sysv["soc"])
            if sysv.get("gpu") is not None:
                r["gpu_sum"] += sysv["gpu"]
                r["gpu_n"] += 1
                r["gpu_max"] = max(r["gpu_max"] or 0, sysv["gpu"])
            r["pressure"] = max(r["pressure"], PRESSURE_RANK.get(sysv.get("pressure"), 0))
            if sysv.get("swap") is not None:
                r["swap_max"] = max(r["swap_max"] or 0, sysv["swap"])
            r["therm"] = max(r["therm"], THERM_RANK.get(sysv.get("therm"), 0))
            if slept_min:
                r["sleeps"] += 1
                r["slept_min"] += slept_min
            for mname in models:
                if mname not in r["models"]:
                    r["models"].append(mname)
            r["zuletzt"] = now
        for name in list(self.active):
            if name not in running:
                self.end(name, "beendet")
        if time.time() - self._last_ckpt > 30:
            self._checkpoint()

    def end(self, name, status):
        with self.lock:
            r = self.active.pop(name, None)
        if r is None:
            return
        r["ende"] = r["zuletzt"]
        rec = self._finalize(r, status)
        self._checkpoint()
        self.event(f"Lauf gespeichert ({status}): {name} · {rec['dauer']} · CPU Ø {rec['cpu_avg_pct']} % "
                   f"(max {rec['cpu_max_pct']} %) · {rec['cpu_kernstunden']} Kernstunden · "
                   f"RAM max {rec['ram_max_mb'] / 1024:.1f} GB -> laeufe.jsonl")

    def finish_all(self):
        """Watchdog endet: laufende Dienste NICHT abschliessen, sondern als 'pausiert' merken.
        Beim naechsten Start wird der Lauf fortgesetzt (Prozess laeuft noch) oder abgeschlossen."""
        with self.lock:
            for r in self.active.values():
                r["pausiert"] = True
            names = list(self.active)
        self._checkpoint()
        for n in names:
            self.event(f"Lauf pausiert: {n} läuft weiter und wird beim nächsten Start fortgesetzt "
                       f"(gespeichert in {self.ckpt.name})")

    # ---- Ausgabe
    def _record(self, r, status):
        try:
            end_t = dt.datetime.strptime(r["ende"], "%Y-%m-%d %H:%M:%S").timestamp()
        except (ValueError, TypeError):
            end_t = time.time()
        start_t = r.get("start_t") or end_t
        dur = max(0.0, end_t - start_t)
        n = max(1, r.get("n", 1))
        rank_p = {v: k for k, v in PRESSURE_RANK.items()}
        rank_t = {v: k for k, v in THERM_RANK.items()}
        return {
            "dienst": r["dienst"], "start": r["start"], "ende": r["ende"], "dauer_s": round(dur),
            "dauer": human_duration(dur), "status": status,
            "vor_watchdog_gestartet": bool(r.get("vor_watchdog_gestartet")),
            "beobachtet_s": round(r.get("beobachtet_s", 0)), "prozesse_max": r.get("prozesse_max", 0),
            "cpu_avg_pct": round(r.get("cpu_sum", 0) / n, 1), "cpu_max_pct": round(r.get("cpu_max", 0), 1),
            "cpu_kernstunden": round(r.get("kern_s", 0) / 3600, 3),
            "ram_avg_mb": round(r.get("ram_sum", 0) / n), "ram_max_mb": round(r.get("ram_max", 0)),
            "rss_max_mb": round(r.get("rss_max", 0)),
            "disk_gelesen_mb": round(r.get("rd_mb", 0), 1), "disk_geschrieben_mb": round(r.get("wr_mb", 0), 1),
            "soc_temp_max": r.get("soc_max"),
            "gpu_avg_pct": round(r["gpu_sum"] / r["gpu_n"], 1) if r.get("gpu_n") else None,
            "gpu_max_pct": r.get("gpu_max"),
            "mem_pressure_max": rank_p.get(r.get("pressure", 0), "normal"),
            "swap_max_mb": round(r["swap_max"]) if r.get("swap_max") is not None else None,
            "thermik_max": rank_t.get(r.get("therm", 0), "ok"),
            "schlafphasen": r.get("sleeps", 0), "geschlafen_min": round(r.get("slept_min", 0), 1),
            "ollama_modelle": list(r.get("models", [])), "befehl": r.get("befehl", ""),
            "pids": list(r.get("pids", [])), "sitzung": self.session,
            "rechner": self.meta.get("chip") or self.meta.get("modell") or "",
            "watchdog_version": VERSION}

    def _finalize(self, r, status):
        rec = self._record(r, status)
        try:
            with open(self.jsonl, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            new = not self.csv.exists()
            if not new:
                with open(self.csv, encoding="utf-8") as f:
                    head = f.readline().strip().split(";")
                if head != self.FIELDS:   # aelteres Format -> beiseitelegen, neu beginnen
                    os.replace(self.csv, self.dir / f"laeufe-alt-{self.session}.csv")
                    new = True
            with open(self.csv, "a", newline="", encoding="utf-8") as f:
                w = csv.writer(f, delimiter=";")
                if new:
                    w.writerow(self.FIELDS)
                w.writerow(["|".join(map(str, rec[k])) if isinstance(rec[k], list)
                            else ("" if rec[k] is None else rec[k]) for k in self.FIELDS])
        except OSError as e:
            DIAG.warn(f"Lauf konnte nicht gespeichert werden: {e}")
        DIAG.info(f"Lauf gespeichert: {json.dumps(rec, ensure_ascii=False)[:400]}")
        return rec

    def _checkpoint(self):
        self._last_ckpt = time.time()
        with self.lock:
            data = {"sitzung": self.session, "laeufe": list(self.active.values()) + list(self.pending)}
        if not data["laeufe"]:
            try:
                self.ckpt.unlink()
            except OSError:
                pass
            return
        try:
            tmp = self.ckpt.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.ckpt)
        except OSError as e:
            DIAG.warn(f"laeufe-aktiv.json nicht schreibbar: {e}")

    def snapshot(self):
        with self.lock:
            out = []
            for r in self.active.values():
                rec = self._record({**r, "ende": now_str()}, "laeuft")
                out.append(rec)
            return out


def read_runs(logdir, limit=5000):
    """laeufe.jsonl (abgeschlossen) + laeufe-aktiv.json (laufend, aus Sicht der Datei)."""
    logdir = Path(logdir)
    runs = []
    p = logdir / "laeufe.jsonl"
    if p.exists():
        with open(p, encoding="utf-8", errors="replace") as f:
            for ln in f:
                try:
                    runs.append(json.loads(ln))
                except ValueError:
                    pass
    return runs[-limit:]


def read_open_runs(logdir):
    """Offene Laeufe aus laeufe-aktiv.json (wenn kein Watchdog laeuft: 'pausiert')."""
    p = Path(logdir) / "laeufe-aktiv.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    tr = RunTracker.__new__(RunTracker)
    tr.session, tr.meta = data.get("sitzung", ""), {}
    out = []
    for r in data.get("laeufe", []):
        try:
            out.append(tr._record({**r, "ende": r.get("zuletzt") or r.get("start")},
                                  "pausiert (Watchdog aus)" if r.get("pausiert") else "offen"))
        except Exception:
            pass
    return out


# --------------------------------------------------------------------------- Messungen

def list_processes():
    out = run(["ps", "-axww", "-o", "pid=,ppid=,pcpu=,rss=,etime=,command="])
    procs = {}
    for line in out.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        try:
            pid, ppid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        procs[pid] = {"pid": pid, "ppid": ppid, "cpu": fnum(parts[2]),
                      "rss_mb": int(fnum(parts[3])) / 1024, "etime": parts[4],
                      "cmd": parts[5]}
    return procs


# --------------------------------------------------------------------------- macOS nativ (ctypes)
#
# Alles hier laeuft ohne sudo. Jeder Teil ist optional: schlaegt etwas fehl, liefert er None
# und das Skript arbeitet mit den Subprozess-Messungen weiter. Die IOKit-Temperatursensoren
# werden vor der ersten Nutzung in einem Kindprozess getestet, damit ein Absturz in einer
# privaten API nie den Watchdog mitreisst.

import ctypes
import ctypes.util

_LIBC = None


def _libc():
    global _LIBC
    if _LIBC is None and IS_MAC:
        try:
            _LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        except OSError:
            _LIBC = False
    return _LIBC or None


def sysctl_raw(name, size=64):
    lib = _libc()
    if not lib:
        return None
    buf = ctypes.create_string_buffer(size)
    ln = ctypes.c_size_t(size)
    if lib.sysctlbyname(name.encode(), buf, ctypes.byref(ln), None, ctypes.c_size_t(0)) != 0:
        return None
    return buf.raw[:ln.value]


def sysctl_int(name):
    raw = sysctl_raw(name, 8)
    if raw is None:
        return None
    return int.from_bytes(raw, "little", signed=False)


def sysctl_str(name):
    raw = sysctl_raw(name, 256)
    return None if raw is None else raw.split(b"\0", 1)[0].decode(errors="replace")


# ---- CPU-Kerne ---------------------------------------------------------------

class CpuCores:
    """Auslastung je logischem Kern ueber host_processor_info (Ticks-Differenzen).

    Kerntyp (E/P) aus hw.perflevelN.*: auf Apple Silicon liefert der Kernel die
    Effizienzkerne zuerst (cpu0..E-1), danach die Performance-Kerne. Wenn die Anzahl
    nicht passt, werden die Kerne nur durchnummeriert.
    """
    PROCESSOR_CPU_LOAD_INFO = 2
    CPU_STATE_MAX = 4  # user, system, idle, nice

    def __init__(self):
        self.ok = False
        self.prev = None
        self.labels = []
        self.types = []
        if not IS_MAC and os.path.exists("/proc/stat"):      # Linux (z. B. Ubuntu-Rechner)
            self.linux = True
            t = self._ticks()
            if t:
                self.prev, self.ok = t, True
                self.types = ["C"] * len(t)
                self.labels = [f"C{i}" for i in range(len(t))]
            return
        self.linux = False
        lib = _libc()
        if not lib:
            return
        try:
            lib.mach_host_self.restype = ctypes.c_uint
            self.host = lib.mach_host_self()
            self.task = ctypes.c_uint.in_dll(lib, "mach_task_self_").value
            lib.host_processor_info.argtypes = [
                ctypes.c_uint, ctypes.c_int, ctypes.POINTER(ctypes.c_uint),
                ctypes.POINTER(ctypes.POINTER(ctypes.c_int)), ctypes.POINTER(ctypes.c_uint)]
            lib.vm_deallocate.argtypes = [ctypes.c_uint, ctypes.c_size_t, ctypes.c_size_t]
            self.lib = lib
            ticks = self._ticks()
            if not ticks:
                return
            n = len(ticks)
            levels = []
            for lvl in range(4):
                cnt = sysctl_int(f"hw.perflevel{lvl}.logicalcpu")
                if not cnt:
                    break
                nm = (sysctl_str(f"hw.perflevel{lvl}.name") or "").lower()
                levels.append(("P" if nm.startswith("perf") else "E" if nm.startswith("eff")
                               else f"L{lvl}", cnt))
            if levels and sum(c for _, c in levels) == n:
                # perflevel0 = Performance; der Kernel nummeriert E-Kerne zuerst
                for kind, cnt in sorted(levels, key=lambda x: x[0] != "E"):
                    for i in range(cnt):
                        self.types.append(kind)
                        self.labels.append(f"{kind}{i}")
            else:
                self.types = ["C"] * n
                self.labels = [f"C{i}" for i in range(n)]
            self.prev = ticks
            self.ok = True
        except Exception:
            self.ok = False

    def _ticks(self):
        if self.linux:
            out = []
            try:
                with open("/proc/stat") as f:
                    for ln in f:
                        if ln.startswith("cpu") and ln[3].isdigit():
                            v = [int(x) for x in ln.split()[1:9]]
                            # user, system, idle(+iowait), nice
                            out.append((v[0], v[2] + v[5] + v[6] + v[7], v[3] + v[4], v[1]))
            except OSError:
                return None
            return out
        ncpu = ctypes.c_uint()
        info = ctypes.POINTER(ctypes.c_int)()
        cnt = ctypes.c_uint()
        if self.lib.host_processor_info(self.host, self.PROCESSOR_CPU_LOAD_INFO, ctypes.byref(ncpu),
                                        ctypes.byref(info), ctypes.byref(cnt)) != 0:
            return None
        try:
            out = []
            for i in range(ncpu.value):
                b = i * self.CPU_STATE_MAX
                # Ticks als vorzeichenlose 32-Bit-Zaehler lesen (koennen ueberlaufen)
                out.append(tuple(info[b + k] & 0xFFFFFFFF for k in range(4)))
            return out
        finally:
            self.lib.vm_deallocate(self.task, ctypes.cast(info, ctypes.c_void_p).value,
                                   cnt.value * ctypes.sizeof(ctypes.c_int))

    def sample(self):
        """-> Liste Auslastung je Kern in % (0..100) seit dem letzten Aufruf."""
        if not self.ok:
            return None
        cur = self._ticks()
        if not cur or not self.prev or len(cur) != len(self.prev):
            self.prev = cur
            return None
        res = []
        mask = (1 << 64) - 1 if self.linux else 0xFFFFFFFF
        for a, b in zip(self.prev, cur):
            d = [(y - x) & mask for x, y in zip(a, b)]
            tot = sum(d)
            busy = d[0] + d[1] + d[3]
            res.append(round(100.0 * busy / tot, 1) if tot else 0.0)
        self.prev = cur
        return res


def core_summary(loads, types):
    """Kennzahlen: wie viele Kerne aktiv (>10 %) bzw. ausgelastet (>80 %), je Typ."""
    if not loads:
        return {}
    out = {"gesamt": round(sum(loads) / len(loads), 1),
           "aktiv": sum(1 for x in loads if x > 10), "voll": sum(1 for x in loads if x > 80),
           "anzahl": len(loads)}
    for kind in sorted(set(types)):
        vals = [x for x, t in zip(loads, types) if t == kind]
        out[kind] = {"anzahl": len(vals), "aktiv": sum(1 for x in vals if x > 10),
                     "last": round(sum(vals) / len(vals), 1)}
    return out


# ---- Prozess-Ressourcen (Footprint, CPU-Zeit, Disk-I/O) ------------------------

class _RusageV2(ctypes.Structure):
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [(n, ctypes.c_uint64) for n in (
        "user_time", "system_time", "pkg_idle_wkups", "interrupt_wkups", "pageins",
        "wired_size", "resident_size", "phys_footprint", "proc_start_abstime",
        "proc_exit_abstime", "child_user_time", "child_system_time", "child_pkg_idle_wkups",
        "child_interrupt_wkups", "child_pageins", "child_elapsed_abstime",
        "diskio_bytesread", "diskio_byteswritten")]


class ProcUsage:
    """proc_pid_rusage: Speicher-Footprint (wie Aktivitaetsanzeige), exakte CPU-Zeit und
    Disk-I/O je Prozess. Nur fuer Prozesse des eigenen Benutzers (sonst None)."""

    def __init__(self):
        self.ok = False
        self.prev = {}  # pid -> (t, cpu_ns, rd, wr)
        self.linux = not IS_MAC and os.path.isdir("/proc/self")
        if self.linux:
            self.hz = os.sysconf("SC_CLK_TCK")
            self.ok = True
            return
        lib = _libc()
        if not lib:
            return
        try:
            lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            tb = (ctypes.c_uint32 * 2)()
            lib.mach_timebase_info(ctypes.byref(tb))
            self.ns_per_tick = tb[0] / tb[1] if tb[1] else 1.0
            self.lib = lib
            self.ok = True
        except Exception:
            pass

    def read(self, pid):
        if not self.ok:
            return None
        if self.linux:
            try:
                with open(f"/proc/{pid}/stat") as f:
                    st = f.read().rsplit(")", 1)[1].split()
                with open(f"/proc/{pid}/status") as f:
                    m = re.search(r"VmRSS:\s+(\d+)", f.read())
                rd = wr = 0
                try:
                    with open(f"/proc/{pid}/io") as f:
                        io = dict(ln.split(": ") for ln in f.read().splitlines())
                    rd, wr = int(io.get("read_bytes", 0)), int(io.get("write_bytes", 0))
                except (OSError, ValueError):
                    pass
                return {"footprint_mb": int(m.group(1)) / 1024 if m else 0,
                        "cpu_ns": (int(st[11]) + int(st[12])) / self.hz * 1e9, "rd": rd, "wr": wr}
            except (OSError, IndexError, ValueError):
                return None
        ri = _RusageV2()
        if self.lib.proc_pid_rusage(pid, 2, ctypes.byref(ri)) != 0:
            return None
        cpu_ns = (ri.user_time + ri.system_time) * self.ns_per_tick
        return {"footprint_mb": ri.phys_footprint / 1048576, "cpu_ns": cpu_ns,
                "rd": ri.diskio_bytesread, "wr": ri.diskio_byteswritten}

    def rates(self, pid, now):
        """-> dict(footprint_mb, cpu (% eines Kerns), rd_mbs, wr_mbs) oder None."""
        r = self.read(pid)
        if r is None:
            self.prev.pop(pid, None)
            return None
        out = {"footprint_mb": r["footprint_mb"], "cpu": None, "rd_mbs": 0.0, "wr_mbs": 0.0}
        p = self.prev.get(pid)
        if p and now > p[0]:
            dt_s = now - p[0]
            out["cpu"] = max(0.0, (r["cpu_ns"] - p[1]) / 1e9 / dt_s * 100)
            out["rd_mbs"] = max(0, r["rd"] - p[2]) / 1048576 / dt_s
            out["wr_mbs"] = max(0, r["wr"] - p[3]) / 1048576 / dt_s
        self.prev[pid] = (now, r["cpu_ns"], r["rd"], r["wr"])
        return out

    def forget_missing(self, alive):
        for pid in list(self.prev):
            if pid not in alive:
                del self.prev[pid]


# ---- Thermik -------------------------------------------------------------------

THERMAL_LEVELS = {0: "normal", 1: "maessig", 2: "hoch", 3: "kritisch", 4: "kritisch"}


class ThermalPressure:
    """Thermischer Druck wie in der Aktivitaetsanzeige (notify-API, ohne sudo)."""

    def __init__(self):
        self.ok = False
        lib = _libc()
        if not lib:
            return
        try:
            self.lib = lib
            self.token = ctypes.c_int()
            if lib.notify_register_check(b"com.apple.system.thermalpressurelevel",
                                         ctypes.byref(self.token)) == 0:
                self.ok = True
        except Exception:
            pass

    def level(self):
        if not self.ok:
            return None
        st = ctypes.c_uint64()
        if self.lib.notify_get_state(self.token, ctypes.byref(st)) != 0:
            return None
        return int(st.value)


def _hid_read_temperatures():
    """Liest alle Temperatursensoren ueber die (private) IOHIDEventSystem-API.
    -> {sensorname: grad_celsius}. NUR in einem Kindprozess aufrufen lassen (siehe TempSensors)."""
    iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    vp = ctypes.c_void_p
    for fn, res, args in (
            ("CFStringCreateWithCString", vp, [vp, ctypes.c_char_p, ctypes.c_uint32]),
            ("CFNumberCreate", vp, [vp, ctypes.c_int, vp]),
            ("CFDictionaryCreate", vp, [vp, vp, vp, ctypes.c_long, vp, vp]),
            ("CFArrayGetCount", ctypes.c_long, [vp]),
            ("CFArrayGetValueAtIndex", vp, [vp, ctypes.c_long]),
            ("CFStringGetCString", ctypes.c_bool, [vp, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]),
            ("CFRelease", None, [vp])):
        f = getattr(cf, fn)
        f.restype, f.argtypes = res, args
    for fn, res, args in (
            ("IOHIDEventSystemClientCreate", vp, [vp]),
            ("IOHIDEventSystemClientSetMatching", ctypes.c_int, [vp, vp]),
            ("IOHIDEventSystemClientCopyServices", vp, [vp]),
            ("IOHIDServiceClientCopyProperty", vp, [vp, vp]),
            ("IOHIDServiceClientCopyEvent", vp, [vp, ctypes.c_int64, ctypes.c_int32, ctypes.c_int64]),
            ("IOHIDEventGetFloatValue", ctypes.c_double, [vp, ctypes.c_int32])):
        f = getattr(iokit, fn)
        f.restype, f.argtypes = res, args

    UTF8 = 0x08000100
    s = lambda t: cf.CFStringCreateWithCString(None, t.encode(), UTF8)
    n32 = lambda v: cf.CFNumberCreate(None, 3, ctypes.byref(ctypes.c_int32(v)))
    keys = (vp * 2)(s("PrimaryUsagePage"), s("PrimaryUsage"))
    vals = (vp * 2)(n32(0xFF00), n32(5))  # Apple-Vendor-Page, Temperatursensor
    kcb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
    vcb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
    match = cf.CFDictionaryCreate(None, keys, vals, 2, ctypes.addressof(kcb), ctypes.addressof(vcb))
    client = iokit.IOHIDEventSystemClientCreate(None)
    if not client:
        return {}
    iokit.IOHIDEventSystemClientSetMatching(client, match)
    services = iokit.IOHIDEventSystemClientCopyServices(client)
    out = {}
    if services:
        product = s("Product")
        buf = ctypes.create_string_buffer(128)
        for i in range(cf.CFArrayGetCount(services)):
            svc = cf.CFArrayGetValueAtIndex(services, i)
            name_ref = iokit.IOHIDServiceClientCopyProperty(svc, product)
            name = f"sensor{i}"
            if name_ref:
                if cf.CFStringGetCString(name_ref, buf, 128, UTF8):
                    name = buf.value.decode(errors="replace")
                cf.CFRelease(name_ref)
            ev = iokit.IOHIDServiceClientCopyEvent(svc, 15, 0, 0)  # 15 = Temperatur
            if ev:
                v = iokit.IOHIDEventGetFloatValue(ev, 15 << 16)
                cf.CFRelease(ev)
                if 0 < v < 150:
                    key, k = name, 2
                    while key in out:
                        key, k = f"{name} #{k}", k + 1
                    out[key] = round(v, 1)
        cf.CFRelease(services)
    cf.CFRelease(client)
    return out


def summarize_temps(raw):
    """Sensoren in Gruppen zusammenfassen (Apple Silicon: 'PMU tdie*' = SoC/CPU-Die)."""
    if not raw:
        return {}
    groups = {"soc": [], "batterie": [], "ssd": [], "sonstige": []}
    for name, v in raw.items():
        n = name.lower()
        if ("tdie" in n or "tdev" in n or "soc" in n or "cpu" in n or "gpu" in n
                or "x86_pkg" in n or "coretemp" in n or "k10temp" in n or "acpitz" in n):
            groups["soc"].append(v)
        elif "batt" in n or "gas gauge" in n:
            groups["batterie"].append(v)
        elif "nand" in n or "ssd" in n:
            groups["ssd"].append(v)
        else:
            groups["sonstige"].append(v)
    out = {}
    if groups["soc"]:
        out["soc_max"] = max(groups["soc"])
        out["soc_avg"] = round(sum(groups["soc"]) / len(groups["soc"]), 1)
    for k in ("batterie", "ssd", "sonstige"):
        if groups[k]:
            out[k] = max(groups[k])
    out["sensoren"] = len(raw)
    return out


class TempSensors:
    """Temperaturen im Kindprozess lesen (Absturzschutz, Timeout)."""

    def __init__(self):
        self.ok = IS_MAC or os.path.isdir("/sys/class/thermal")
        self.fails = 0
        self.last_raw = {}

    @staticmethod
    def _linux():
        raw = {}
        for z in sorted(Path("/sys/class/thermal").glob("thermal_zone*")):
            try:
                name = (z / "type").read_text().strip()
                v = int((z / "temp").read_text().strip()) / 1000
                if 0 < v < 150:
                    raw[f"{name} ({z.name})"] = round(v, 1)
            except (OSError, ValueError):
                pass
        return raw

    def read(self):
        if not self.ok:
            return None
        if not IS_MAC:
            raw = self._linux()
            if not raw:
                self.ok = False
                return None
            self.last_raw = raw
            return summarize_temps(raw)
        try:
            r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--_temps"],
                               capture_output=True, text=True, timeout=8)
            raw = json.loads(r.stdout or "{}") if r.returncode == 0 else {}
        except Exception:
            raw = {}
        if not raw:
            self.fails += 1
            DIAG.debug(f"Temperatursensoren: keine Werte (Versuch {self.fails}/3)")
            if self.fails >= 3:  # API nicht verfuegbar -> nicht weiter versuchen
                self.ok = False
            return None
        self.fails = 0
        self.last_raw = raw
        return summarize_temps(raw)


# --------------------------------------------------------------------------- Regeln

MAX_RULES = 60
MAX_PATTERNS = 40
MAX_PATTERN_LEN = 200


def _clean_list(v):
    if isinstance(v, str):
        v = re.split(r"[\n,]", v)
    if not isinstance(v, list):
        return []
    out = []
    for x in v:
        x = str(x).strip()
        if x and x not in out:
            out.append(x[:MAX_PATTERN_LEN])
    return out[:MAX_PATTERNS]


def normalize_rules(raw):
    """Prueft und bereinigt eine Regel-Konfiguration. -> (config, fehlerliste)"""
    errors = []
    if not isinstance(raw, dict):
        return None, ["Konfiguration muss ein JSON-Objekt sein."]
    rules_in = raw.get("regeln", [])
    if not isinstance(rules_in, list):
        return None, ["'regeln' muss eine Liste sein."]
    if len(rules_in) > MAX_RULES:
        errors.append(f"Hoechstens {MAX_RULES} Regeln erlaubt.")
    rules, names = [], set()
    for i, r in enumerate(rules_in[:MAX_RULES], 1):
        if not isinstance(r, dict):
            errors.append(f"Regel {i}: ungueltiges Format.")
            continue
        name = str(r.get("name", "")).strip()[:40]
        if not name:
            errors.append(f"Regel {i}: Name fehlt.")
            continue
        if name.lower() in names:
            errors.append(f"Regel '{name}': Name doppelt.")
            continue
        names.add(name.lower())
        muster = _clean_list(r.get("muster", []))
        aus = _clean_list(r.get("ausschluss", []))
        if not muster:
            errors.append(f"Regel '{name}': mindestens ein Suchmuster noetig.")
        for m in muster + aus:
            if m.lower().startswith("re:"):
                try:
                    re.compile(m[3:])
                except re.error as e:
                    errors.append(f"Regel '{name}': ungueltiger Regex '{m}': {e}")
        rules.append({"name": name, "muster": muster, "ausschluss": aus,
                      "wach_halten": bool(r.get("wach_halten", True)),
                      "aktiv": bool(r.get("aktiv", True))})
    excl = _clean_list(raw.get("ausschluss_global", DEFAULT_GLOBAL_EXCLUDES))
    return {"version": 1, "ausschluss_global": excl, "regeln": rules}, errors


def default_config():
    return {"version": 1, "ausschluss_global": list(DEFAULT_GLOBAL_EXCLUDES),
            "regeln": json.loads(json.dumps(DEFAULT_RULES))}


class RuleStore:
    """rules.json laden/speichern; erkennt Aenderungen an der Datei (mtime)."""

    def __init__(self, path):
        self.path = Path(path).expanduser()
        self.lock = threading.Lock()
        self.config = default_config()
        self.error = None
        self.version = 0      # steigt bei jedem erfolgreichen Laden (Datei oder Dashboard)
        self._mtime = None
        if not self.path.exists():
            self._write(self.config)
        self._load()

    def _write(self, cfg):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, self.path)

    def _load(self):
        try:
            self._mtime = self.path.stat().st_mtime
            with open(self.path, encoding="utf-8") as f:
                cfg, errs = normalize_rules(json.load(f))
            if cfg is None or errs:
                raise ValueError("; ".join(errs))
            self.config, self.error = cfg, None
            self.version += 1
        except Exception as e:  # kaputte Datei: letzte gueltige Regeln behalten
            self.error = f"{self.path}: {e}"
        return self.error is None

    def maybe_reload(self):
        """True, wenn die Datei geaendert und neu geladen wurde."""
        try:
            m = self.path.stat().st_mtime
        except OSError:
            return False
        if m == self._mtime:
            return False
        with self.lock:
            self._load()
        return True

    def save(self, raw):
        cfg, errs = normalize_rules(raw)
        if cfg is None or errs:
            return errs or ["ungueltig"]
        with self.lock:
            self._write(cfg)
            self._load()
        return []

    def reset(self):
        with self.lock:
            self._write(default_config())
            self._load()

    def get(self):
        with self.lock:
            return json.loads(json.dumps(self.config))


def _pred(pattern):
    if pattern.lower().startswith("re:"):
        rx = re.compile(pattern[3:], re.IGNORECASE)
        return lambda c, cl: rx.search(c) is not None
    pl = pattern.lower()
    return lambda c, cl: pl in cl


def compile_rules(cfg):
    compiled = []
    for r in cfg["regeln"]:
        if not r["aktiv"]:
            continue
        try:
            compiled.append((r, [_pred(m) for m in r["muster"]],
                             [_pred(m) for m in r["ausschluss"]]))
        except re.error:
            continue
    excl = [x.lower() for x in cfg["ausschluss_global"]]
    return compiled, excl


def classify(procs, compiled):
    """-> (groups {regelname: [proc...]}, roots {pid: regelname}, assign {pid: regelname|None})

    Erste passende Regel gewinnt. Prozesse ohne eigene Regel erben die ihres Elternprozesses
    (Worker, Subprozesse). Global ausgeschlossene Prozesse erben nichts.
    """
    rules, excl = compiled
    me = os.getpid()
    direct = {}
    for p in procs.values():
        c = p["cmd"]
        cl = c.lower()
        if (p["pid"] == me or p["ppid"] == me or "<defunct>" in cl
                or any(x in cl for x in excl)):
            direct[p["pid"]] = False
            continue
        direct[p["pid"]] = None
        for r, inc, exc in rules:
            if any(f(c, cl) for f in inc) and not any(f(c, cl) for f in exc):
                direct[p["pid"]] = r["name"]
                break

    assign = {}

    def resolve(pid):
        chain = []
        cur = pid
        res = None
        while True:
            if cur in assign:
                res = assign[cur]
                break
            d = direct.get(cur)
            if d is False or cur not in procs:
                res = None
                break
            if d:
                res = d
                break
            chain.append(cur)
            parent = procs[cur]["ppid"]
            if parent <= 1 or parent == cur or len(chain) > 64:
                res = None
                break
            cur = parent
        for c in chain:
            assign[c] = res
        if cur not in assign and cur in procs:
            assign[cur] = res if direct.get(cur) is not False else None
        return assign.get(pid, res)

    groups = {r["name"]: [] for r, _, _ in rules}
    roots = {}
    for pid in procs:
        name = resolve(pid)
        if name:
            groups.setdefault(name, []).append(procs[pid])
            parent = procs[pid]["ppid"]
            pname = resolve(parent) if parent in procs and parent != pid else None
            if direct.get(pid) == name and pname != name:
                roots[pid] = name
    return groups, roots, assign


def gpu_stats():
    if not IS_MAC:
        return None, None
    out = run(["ioreg", "-r", "-d", "1", "-w", "0", "-c", "IOAccelerator"])
    u = re.search(r'"Device Utilization %"\s*=\s*(\d+)', out)
    m = re.search(r'"In use system memory"\s*=\s*(\d+)', out)
    return (int(u.group(1)) if u else None,
            int(m.group(1)) / 1048576 if m else None)


def mem_stats():
    if not IS_MAC:
        try:  # Linux-Fallback
            with open("/proc/meminfo") as f:
                mi = {ln.split(":")[0]: int(ln.split()[1]) for ln in f if ln.strip()}
            used = (mi["MemTotal"] - mi.get("MemAvailable", mi.get("MemFree", 0))) / 1024
            return (used, mi["MemTotal"] / 1024, "normal",
                    (mi.get("SwapTotal", 0) - mi.get("SwapFree", 0)) / 1024)
        except (OSError, KeyError, ValueError, IndexError):
            return None, None, "?", None
    out = run(["vm_stat"])
    m = re.search(r"page size of (\d+) bytes", out)
    page = int(m.group(1)) if m else 16384

    def pages(label):
        mm = re.search(rf"{label}:\s+(\d+)", out)
        return int(mm.group(1)) if mm else 0

    used_mb = (pages("Pages active") + pages("Pages wired down")
               + pages("Pages occupied by compressor")) * page / 1048576
    # sysctl direkt per ctypes (spart drei Subprozesse je Messung), sonst ueber das Kommando
    total = sysctl_int("hw.memsize")
    if total is None:
        total = fnum(run(["sysctl", "-n", "hw.memsize"]).strip())
    total_mb = total / 1048576 or None
    lvl = sysctl_int("kern.memorystatus_vm_pressure_level")
    if lvl is None:
        lvl = run(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"]).strip()
    pressure = {"1": "normal", "2": "WARN", "4": "KRITISCH"}.get(str(lvl), str(lvl) or "?")
    raw = sysctl_raw("vm.swapusage", 32)
    if raw and len(raw) >= 24:
        swap_mb = int.from_bytes(raw[16:24], "little") / 1048576   # xsu_used
    else:
        sw = re.search(r"used = ([\d.,]+)M", run(["sysctl", "-n", "vm.swapusage"]))
        swap_mb = fnum(sw.group(1)) if sw else None
    return used_mb, total_mb, pressure, swap_mb


def power_stats():
    if not IS_MAC:
        return "?", None
    out = run(["pmset", "-g", "batt"])
    src = "AC" if "AC Power" in out else ("Akku" if "Battery Power" in out else "?")
    m = re.search(r"(\d+)%", out)
    return src, (int(m.group(1)) if m else None)


def thermal_state():
    if not IS_MAC:
        return "?"
    out = run(["pmset", "-g", "therm"])
    m = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", out)
    if m and m.group(1) != "100":
        return f"gedrosselt({m.group(1)}%)"
    lvl = re.search(r"[Tt]hermal [Ww]arning [Ll]evel\s*(?:=|set to)\s*(\d+)", out)
    if lvl and lvl.group(1) != "0":
        return f"warnstufe {lvl.group(1)}"
    return "ok"


def lid_closed():
    if not IS_MAC:
        return None
    out = run(["ioreg", "-r", "-k", "AppleClamshellState", "-d", "4"])
    m = re.search(r'"AppleClamshellState"\s*=\s*(Yes|No)', out)
    return None if not m else m.group(1) == "Yes"


def sleep_assertion_active():
    out = run(["pmset", "-g", "assertions"])
    m = re.search(r"PreventUserIdleSystemSleep\s+(\d)", out)
    return bool(m and m.group(1) == "1")


def recent_sleep_events(n=8):
    if not IS_MAC:
        return []
    out = run(f"pmset -g log | grep -E ' (Sleep|Wake|DarkWake) ' | tail -n {n}",
              timeout=45, shell=True)
    return [re.sub(r"\s+", " ", ln).strip()[:220] for ln in out.splitlines() if ln.strip()]


def top_processes(procs, n=3):
    top = sorted(procs.values(), key=lambda p: p["cpu"], reverse=True)[:n]
    return ", ".join(f'{short_name(p["cmd"])}:{p["cpu"]:.0f}%' for p in top)


# --------------------------------------------------------------------------- caffeinate

class Caffeinator:
    def __init__(self, enabled, display):
        self.enabled = enabled and IS_MAC
        self.display = display
        self.proc = None

    @property
    def active(self):
        return self.proc is not None and self.proc.poll() is None

    def on(self):
        if not self.enabled or self.active:
            return False
        # -i Idle-Sleep, -m Platten-Sleep, -s System-Sleep (nur am Netzteil wirksam)
        args = ["caffeinate", "-i", "-m", "-s"] + (["-d"] if self.display else [])
        args += ["-w", str(os.getpid())]  # stirbt automatisch mit dem Watchdog
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        return True

    def off(self):
        if self.active:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except Exception:
                self.proc.kill()
            self.proc = None
            return True
        return False


# --------------------------------------------------------------------------- Statistik

class Stats:
    def __init__(self):
        self.d = {}
        self.sleeps = []
        self.pressure = {}
        self.samples = 0
        self.start = time.time()
        self.throttled = 0
        self.on_battery = 0
        self.hints = set()

    def add(self, key, val):
        if val is None:
            return
        s = self.d.setdefault(key, [0.0, 0, float("-inf")])
        s[0] += val
        s[1] += 1
        s[2] = max(s[2], val)

    def line(self, key, unit, fmt="{:.0f}"):
        if key not in self.d:
            return None
        tot, cnt, mx = self.d[key]
        return f"{key:<28} Ø {fmt.format(tot / cnt)}{unit:<4} max {fmt.format(mx)}{unit}"


# --------------------------------------------------------------------------- Ollama

OLLAMA_SETTINGS = {
    # Schluessel: (Kurzbeschreibung, Standard laut Ollama)
    "OLLAMA_CONTEXT_LENGTH": ("Kontextlänge, wenn eine Anfrage keine (num_ctx) mitschickt",
                              "nach VRAM: <24 GB 4k, 24-48 GB 32k, >=48 GB 256k"),
    "OLLAMA_NUM_PARALLEL": ("Anfragen, die ein Modell gleichzeitig bearbeitet - vervielfacht "
                            "den Speicher für den Kontext (KV-Cache)", "1"),
    "OLLAMA_MAX_LOADED_MODELS": ("Modelle, die gleichzeitig geladen sein dürfen", "3 je GPU"),
    "OLLAMA_KEEP_ALIVE": ("Wie lange ein Modell nach der letzten Anfrage geladen bleibt", "5m"),
    "OLLAMA_MAX_QUEUE": ("Maximal wartende Anfragen, danach Fehler 503", "512"),
    "OLLAMA_FLASH_ATTENTION": ("Flash Attention (schneller, weniger Speicher für den Kontext). "
                               "1 erzwingt, 0 schaltet ab; 'false' im Log heißt meist nur "
                               "'nicht erzwungen'", "automatisch, wenn unterstützt"),
    "OLLAMA_KV_CACHE_TYPE": ("Genauigkeit des Kontext-Speichers: f16, q8_0 (halb so groß), "
                             "q4_0 (ein Viertel)", "f16"),
    "OLLAMA_HOST": ("Adresse, auf der der Server lauscht", "127.0.0.1:11434"),
    "OLLAMA_ORIGINS": ("Erlaubte Browser-Ursprünge (CORS)", "localhost"),
    "OLLAMA_MODELS": ("Ordner der Modelle", "~/.ollama/models"),
    "OLLAMA_LOAD_TIMEOUT": ("Abbruch, wenn das Laden eines Modells hängt", "5m"),
    "OLLAMA_GPU_OVERHEAD": ("Reservierter GPU-Speicher je GPU (Bytes)", "0"),
    "OLLAMA_SCHED_SPREAD": ("Modell auf alle GPUs verteilen", "false"),
    "OLLAMA_NEW_ENGINE": ("Neue Ollama-Engine statt llama.cpp", ""),
    "OLLAMA_DEBUG": ("Ausführliches Logging", "false"),
}

MODEL_ENDPOINTS = ("/api/chat", "/api/generate", "/api/embed", "/api/embeddings",
                   "/v1/chat/completions", "/v1/completions", "/v1/embeddings",
                   "/v1/responses", "/v1/messages")

_GIN_RE = re.compile(r'\[GIN\] (\d{4}/\d\d/\d\d - \d\d:\d\d:\d\d) \|\s*(\d{3}) \|\s*([^|]+?)\s*\|'
                     r'\s*([^|]+?)\s*\|\s*(\w+)\s+"([^"]+)"')
_DUR_RE = re.compile(r"([\d.]+)(h|ms|µs|us|ns|m|s)")
_OFFLOAD_RE = re.compile(r"offload(?:ed|ing)?\D{0,20}(\d+)\s*/\s*(\d+) layers to GPU", re.I)


def go_duration_s(txt):
    """'1m2.5s' / '523.1ms' / '45µs' -> Sekunden"""
    mult = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "µs": 1e-6, "us": 1e-6, "ns": 1e-9}
    return sum(float(v) * mult[u] for v, u in _DUR_RE.findall(txt.strip()))


def parse_server_config(line):
    """'... msg="server config" env="map[OLLAMA_HOST:http://127.0.0.1:11434 OLLAMA_KEEP_ALIVE:5m0s ...]"'"""
    m = re.search(r'env="?map\[(.*)\]"?\s*$', line.strip())
    if not m:
        return {}
    body = m.group(1)
    keys = list(re.finditer(r"(?:(?<=\s)|^)([A-Z][A-Z0-9_]+):", body))
    out = {}
    for i, k in enumerate(keys):
        end = keys[i + 1].start() if i + 1 < len(keys) else len(body)
        out[k.group(1)] = body[k.end():end].strip()
    return out


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def listening_ports(pids):
    """-> {pid: {(host, port), ...}} der TCP-Ports, auf denen diese Prozesse lauschen."""
    pids = sorted({int(x) for x in pids})
    res = {}
    if not pids:
        return res
    out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-a", "-p", ",".join(map(str, pids)),
               "-F", "pn"], timeout=6)
    cur = None
    for ln in out.splitlines():
        if ln.startswith("p") and ln[1:].isdigit():
            cur = int(ln[1:])
        elif ln.startswith("n") and cur:
            host, _, port = ln[1:].rpartition(":")
            if port.isdigit():
                res.setdefault(cur, set()).add((host, int(port)))
    if not out and not IS_MAC:  # Linux ohne lsof: ss
        for ln in run(["ss", "-ltnpH"], timeout=4).splitlines():
            parts = ln.split()
            if len(parts) < 4:
                continue
            host, _, port = parts[3].rpartition(":")
            for pm in re.finditer(r"pid=(\d+)", ln):
                pid = int(pm.group(1))
                if pid in pids and port.isdigit():
                    res.setdefault(pid, set()).add((host, int(port)))
    return res


def process_env(pid):
    """OLLAMA_*-Umgebungsvariablen eines eigenen Prozesses (macOS: ps eww, Linux: /proc)."""
    out = {}
    if IS_MAC:
        txt = run(["ps", "eww", "-o", "command=", "-p", str(pid)], timeout=3)
        for m in re.finditer(r"(?:^|\s)(OLLAMA_[A-Z0-9_]+)=(\S*)", txt):
            out[m.group(1)] = m.group(2)
    else:
        try:
            for e in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
                k, _, v = e.decode(errors="replace").partition("=")
                if k.startswith("OLLAMA_"):
                    out[k] = v
        except OSError:
            pass
    return out


def parse_runner(cmd):
    """Werte aus der Kommandozeile eines 'ollama runner'-Prozesses."""
    out = {}
    for key, name in (("--port", "port"), ("--ctx-size", "kontext"), ("--parallel", "parallel"),
                      ("--n-gpu-layers", "gpu_schichten"), ("--batch-size", "batch"),
                      ("--threads", "threads")):
        m = re.search(re.escape(key) + r"[ =](\S+)", cmd)
        if m:
            out[name] = m.group(1)
    m = re.search(r"--model[ =](\S+)", cmd)
    if m:
        out["modell"] = os.path.basename(m.group(1))[:40]
    out["neue_engine"] = "--ollama-engine" in cmd
    return out


class OllamaMonitor:
    """Liest Ollama aus, ohne etwas zu veraendern:
    - Version, geladene Modelle (/api/version, /api/ps), Modelldetails (/api/show, gecacht)
    - Server-Einstellungen aus der Zeile 'server config' in ~/.ollama/logs/server.log
    - Anfragen + Antwortzeiten aus den [GIN]-Zeilen desselben Logs (nur neue Zeilen)
    """

    def __init__(self, base=None, log_path=None, use_log=True, pid=None):
        host = base or os.environ.get("OLLAMA_HOST") or "127.0.0.1:11434"
        if "://" not in host:
            host = "http://" + host
        host = host.replace("0.0.0.0", "127.0.0.1")
        self.base = host.rstrip("/")
        self.pid = pid
        # Nur die Haupt-Instanz schreibt nach ~/.ollama/logs/server.log
        self.log_path = Path(log_path or Path.home() / ".ollama/logs/server.log") if use_log else None
        self.log_off = (self.log_path.stat().st_size
                        if self.log_path and self.log_path.exists() else 0)
        self.show_cache = {}
        self.installed = []
        self.tags_time = 0.0
        self.config = {}
        self.config_time = ""
        self.offload = None
        self.lock = threading.Lock()
        self.status = {}
        self._scan_config()

    def _get(self, path, data=None, timeout=1.5):
        req = urllib.request.Request(self.base + path,
                                     data=json.dumps(data).encode() if data is not None else None,
                                     headers={"Content-Type": "application/json"})
        with _NO_PROXY_OPENER.open(req, timeout=timeout) as r:
            return json.load(r)

    def _scan_config(self):
        """Letzte 'server config'-Zeile und letzte Offload-Info im Log suchen (vom Ende her)."""
        if self.log_path is None:
            return
        try:
            size = self.log_path.stat().st_size
            with open(self.log_path, "rb") as f:
                f.seek(max(0, size - 4 * 1024 * 1024))
                lines = f.read().decode("utf-8", errors="replace").splitlines()
        except OSError:
            return
        for ln in reversed(lines):
            if not self.config and 'msg="server config"' in ln:
                self.config = parse_server_config(ln)
                mt = re.search(r"time=(\S+)", ln)
                self.config_time = mt.group(1) if mt else ""
            if self.offload is None:
                mo = _OFFLOAD_RE.search(ln)
                if mo:
                    self.offload = f"{mo.group(1)}/{mo.group(2)}"
            if self.config and self.offload is not None:
                break

    def _env_fallback(self, procs):
        """Ohne Log: Umgebung des Server-Prozesses, sonst launchctl (Ollama.app) bzw. /proc (Linux)."""
        if self.pid:
            env = process_env(self.pid)
            if env:
                return env
        out = {}
        if IS_MAC:
            for k in OLLAMA_SETTINGS:
                v = run(["launchctl", "getenv", k], timeout=2).strip()
                if v:
                    out[k] = v
        else:
            for p in procs.values():
                if "ollama" in p["cmd"].lower() and " serve" in p["cmd"].lower():
                    try:
                        env = Path(f"/proc/{p['pid']}/environ").read_bytes().split(b"\0")
                        for e in env:
                            k, _, v = e.decode(errors="replace").partition("=")
                            if k.startswith("OLLAMA_"):
                                out[k] = v
                    except OSError:
                        pass
                    break
        return out

    def _model_info(self, name, digest):
        key = digest or name
        if key in self.show_cache:
            return self.show_cache[key]
        info = {}
        try:
            d = self._get("/api/show", {"model": name}, timeout=3)
            mi = d.get("model_info") or {}
            for k, v in mi.items():
                if k.endswith(".context_length"):
                    info["ctx_max"] = v
                elif k == "general.parameter_count":
                    info["params"] = v
            prm = {}
            for ln in (d.get("parameters") or "").splitlines():
                parts = ln.split(None, 1)
                if len(parts) == 2 and parts[0] in ("num_ctx", "temperature", "num_predict",
                                                    "top_k", "top_p", "num_gpu"):
                    prm[parts[0]] = parts[1].strip().strip('"')
            info["modelfile"] = prm
            info["capabilities"] = d.get("capabilities") or []
        except Exception:
            return info              # nicht cachen - beim naechsten Mal erneut versuchen
        self.show_cache[key] = info
        return info

    def _read_new_log(self):
        """Neue [GIN]-Zeilen seit dem letzten Aufruf: Anzahl, Antwortzeiten, Fehler."""
        req, durs, errs = 0, [], 0
        if self.log_path is None:
            return req, durs, errs
        try:
            size = self.log_path.stat().st_size
        except OSError:
            return req, durs, errs
        if size < self.log_off:          # Log rotiert (Ollama neu gestartet)
            self.log_off = 0
        if size == self.log_off:
            return req, durs, errs
        with open(self.log_path, "rb") as f:
            f.seek(self.log_off)
            chunk = f.read(min(size - self.log_off, 8 * 1024 * 1024))
        end = chunk.rfind(b"\n")
        if end < 0:
            return req, durs, errs
        self.log_off += end + 1
        for ln in chunk[:end].decode("utf-8", errors="replace").splitlines():
            if 'msg="server config"' in ln:
                cfg = parse_server_config(ln)
                if cfg:
                    self.config = cfg
                    mt = re.search(r"time=(\S+)", ln)
                    self.config_time = mt.group(1) if mt else ""
            mo = _OFFLOAD_RE.search(ln)
            if mo:
                self.offload = f"{mo.group(1)}/{mo.group(2)}"
            m = _GIN_RE.search(ln)
            if m and m.group(6).split("?")[0] in MODEL_ENDPOINTS:
                req += 1
                durs.append(go_duration_s(m.group(3)))
                if int(m.group(2)) >= 400:
                    errs += 1
        return req, durs, errs

    def poll(self, procs=None):
        """Eine Messung. -> (zeilenwerte fuer CSV oder None, status fuer das Dashboard)"""
        st = {"erreichbar": False, "url": self.base, "pid": self.pid,
              "log": str(self.log_path) if self.log_path else "",
              "log_vorhanden": bool(self.log_path and self.log_path.exists())}
        ps = []
        try:
            st["version"] = self._get("/api/version").get("version", "?")
            st["erreichbar"] = True
            if getattr(self, "_down", False):
                DIAG.info(f"Ollama {self.base}: wieder erreichbar")
            self._down = False
        except Exception as e:
            st["fehler"] = f"/api/version: {e}"
            if not getattr(self, "_down", False):   # nur beim Wechsel protokollieren
                DIAG.debug(f"Ollama {self.base}: nicht erreichbar ({e})")
            self._down = True
        if st["erreichbar"]:
            try:
                raw = self._get("/api/ps")
                ps = raw.get("models") or []
                st["ps_roh"] = len(ps)
            except Exception as e:
                st["fehler"] = f"/api/ps: {e}"
                DIAG.warn(f"Ollama {self.base}: /api/ps fehlgeschlagen ({e})")
            # installierte Modelle (aendert sich selten -> alle 60 s)
            if time.time() - self.tags_time > 60:
                try:
                    tags = self._get("/api/tags", timeout=3).get("models") or []
                    self.installed = [{
                        "name": t.get("name") or t.get("model", "?"),
                        "groesse_gb": round((t.get("size") or 0) / 1e9, 1),
                        "parameter": (t.get("details") or {}).get("parameter_size", ""),
                        "quant": (t.get("details") or {}).get("quantization_level", ""),
                        "familie": (t.get("details") or {}).get("family", ""),
                        "geaendert": (t.get("modified_at") or "")[:10]} for t in tags]
                    self.tags_time = time.time()
                except Exception as e:
                    st["fehler"] = f"/api/tags: {e}"
        req, durs, errs = self._read_new_log()
        models = []
        for m in ps:
            size, vram = m.get("size", 0) or 0, m.get("size_vram", 0) or 0
            det = m.get("details") or {}
            info = self._model_info(m.get("name") or m.get("model", ""), m.get("digest", ""))
            models.append({
                "name": m.get("name") or m.get("model", "?"),
                "parameter": det.get("parameter_size", ""), "quant": det.get("quantization_level", ""),
                "familie": det.get("family", ""), "groesse_gb": round(size / 1e9, 1),
                "vram_gb": round(vram / 1e9, 1), "gpu_pct": round(100 * vram / size) if size else None,
                "kontext": m.get("context_length"), "kontext_max": info.get("ctx_max"),
                "engine": m.get("runner") or det.get("format", ""),
                "modelfile": info.get("modelfile", {}), "faehigkeiten": info.get("capabilities", []),
                "bis": m.get("expires_at", "")})
        cfg = dict(self.config)
        quelle = "server.log" if cfg else ""
        if not cfg and procs is not None:
            cfg = self._env_fallback(procs)
            quelle = "Umgebung" if cfg else ""
        loaded = {m["name"] for m in models}
        st["installiert"] = sorted(({**t, "geladen": t["name"] in loaded} for t in self.installed),
                                   key=lambda t: (not t["geladen"], t["name"]))
        st.update({"modelle": models, "einstellungen": cfg, "quelle": quelle,
                   "konfig_zeit": self.config_time, "offload": self.offload,
                   "hinweise": ollama_hints(cfg, models), "zeit": now_str()})
        with self.lock:
            self.status = st
        if not st["erreichbar"] and not models:
            return None, st
        row = {"modelle": len(models), "vram_gb": round(sum(x["vram_gb"] for x in models), 1),
               "ram_gb": round(sum(x["groesse_gb"] - x["vram_gb"] for x in models), 1),
               "req": req, "fehler": errs,
               "dauer_s": round(sum(durs) / len(durs), 2) if durs else None,
               "dauer_max_s": round(max(durs), 2) if durs else None}
        return row, st

    def get_status(self):
        with self.lock:
            return dict(self.status)


def ollama_hints(cfg, models):
    """Einordnung der Werte - nur Hinweise, nichts wird geaendert."""
    de = lambda n: f"{n:,}".replace(",", ".")
    out = []
    host = cfg.get("OLLAMA_HOST", "")
    if "0.0.0.0" in host or "[::]" in host:
        out.append(("ernst", f"OLLAMA_HOST={host}: Ollama ist im Netzwerk erreichbar, und die API "
                             "hat keine Anmeldung. Für lokale Scans 127.0.0.1 verwenden."))
    origins = cfg.get("OLLAMA_ORIGINS", "").strip("[] ").split()
    if any(o in ("*", "http://*", "https://*") for o in origins):
        out.append(("ernst", "OLLAMA_ORIGINS erlaubt jede Webseite: fremde Seiten im Browser "
                             "können die lokale API ansprechen."))
    total_gb = (sysctl_int("hw.memsize") or 0) / 1e9
    for m in models:
        if total_gb and m["vram_gb"] > 0.6 * total_gb:
            out.append(("warnung", f"{m['name']} belegt {m['vram_gb']:.0f} GB, das sind "
                                   f"{100 * m['vram_gb'] / total_gb:.0f} % des gesamten RAM. Für "
                                   "Scanner, Browser usw. bleibt wenig übrig - Memory Pressure und "
                                   "Swap im Blick behalten."))
        if m["gpu_pct"] is not None and m["gpu_pct"] < 100:
            out.append(("warnung", f"{m['name']}: nur {m['gpu_pct']} % auf der GPU, der Rest läuft "
                                   "auf der CPU und ist deutlich langsamer. Abhilfe: kleineren Kontext, "
                                   "weniger parallele Anfragen oder ein kleineres Modell."))
        if m["kontext"] and m["kontext_max"] and m["kontext"] < m["kontext_max"] and m["kontext"] < 32768:
            out.append(("info", f"{m['name']}: Kontext {de(m['kontext'])} Token aktiv, das Modell kann "
                                f"{de(m['kontext_max'])}. Längere Eingaben werden abgeschnitten, "
                                "für Code-Analyse ist das oft zu knapp."))
    try:
        par = int(cfg.get("OLLAMA_NUM_PARALLEL", "0") or 0)
    except ValueError:
        par = 0
    if par > 1:
        out.append(("info", f"OLLAMA_NUM_PARALLEL={par}: jede parallele Anfrage bekommt eigenen "
                            f"Kontext-Speicher, der Bedarf steigt auf das {par}-Fache."))
    ka = cfg.get("OLLAMA_KEEP_ALIVE", "")
    if ka and not ka.startswith("-") and 0 < go_duration_s(ka) < 600:
        out.append(("info", f"OLLAMA_KEEP_ALIVE={ka}: zwischen Scan-Läufen wird das Modell entladen "
                            "und muss jedes Mal neu geladen werden."))
    return out


class OllamaHub:
    """Findet ALLE lokalen Ollama-Instanzen und liest jede aus.

    Manche Tools (z. B. Coderaster) starten einen eigenen 'ollama serve' auf einem freien Port.
    Gesucht wird ueber die Ports, auf denen Ollama-Prozesse bzw. Prozesse der Regeln lauschen;
    als Ollama zaehlt ein Port, der auf /api/version antwortet. Dazu kommen die Runner-Prozesse
    ('ollama runner'), die Ollama je geladenem Modell startet - mit Kontext, Parallelitaet usw.
    """

    def __init__(self):
        self.main = OllamaMonitor()
        self.mons = {self.main.base: self.main}
        self.lock = threading.Lock()
        self.status = {"instanzen": []}
        self._cand_key = None
        self._found = {}           # base -> pid
        self._last_scan = 0.0
        self._not_ollama = set()   # Ports, die keine Ollama-API sind (nicht erneut fragen)

    @staticmethod
    def _probe(base):
        try:
            with _NO_PROXY_OPENER.open(base + "/api/version", timeout=0.6) as r:
                return "version" in json.load(r)
        except Exception:
            return False

    def _discover(self, procs, assign):
        def is_gui(cmd):
            # Hauptprogramm einer macOS-App (z. B. Ollama.app/Contents/MacOS/Ollama): Oberflaeche,
            # die hoechstens an den echten Server weiterleitet -> keine eigene Instanz
            return "/contents/macos/" in cmd.lower()
        cands = {p["pid"] for p in procs.values()
                 if not is_gui(p["cmd"])
                 and (("ollama" in p["cmd"].lower() and " runner" not in p["cmd"].lower())
                      or (assign and assign.get(p["pid"])))}
        cands.discard(os.getpid())
        key = tuple(sorted(cands))
        # neu suchen, wenn sich die Kandidaten aendern - sonst hoechstens jede Minute
        if key == self._cand_key and time.time() - self._last_scan < 60:
            return
        self._cand_key, self._last_scan = key, time.time()
        found = {}
        for pid, addrs in listening_ports(cands).items():
            for host, port in addrs:
                h = "[::1]" if host in ("[::1]", "::1") else "127.0.0.1"
                if host not in ("*", "0.0.0.0", "127.0.0.1", "localhost", "[::1]", "::1", "[::]"):
                    continue
                base = f"http://{h}:{port}"
                if (pid, port) in self._not_ollama:
                    continue
                if base == self.main.base or self._probe(base):
                    found[base] = pid
                else:
                    self._not_ollama.add((pid, port))
        self._found = found
        DIAG.debug(f"Ollama-Suche: {len(cands)} Kandidaten-Prozesse, Instanzen: "
                   + (", ".join(f"{b} (PID {p})" for b, p in found.items()) or "keine")
                   + (f"; ignorierte Ports: {sorted(self._not_ollama)[:10]}" if self._not_ollama else ""))

    @staticmethod
    def _owner(pid, procs, assign):
        """Wer hat die Instanz gestartet? -> (regel oder None, kurzer Prozessname des Elternteils)"""
        cur, parent_name = pid, ""
        for _ in range(64):
            p = procs.get(cur)
            if not p:
                break
            rule = assign.get(cur) if assign else None
            if rule and rule != "LLM-Backend":
                return rule, short_name(p["cmd"])
            par = procs.get(p["ppid"])
            if par and not parent_name:
                parent_name = short_name(par["cmd"])
            if p["ppid"] <= 1:
                break
            cur = p["ppid"]
        return None, parent_name

    def poll(self, procs, assign=None):
        self._discover(procs, assign)
        main_pid = self._found.get(self.main.base)
        self.main.pid = main_pid
        for base, pid in self._found.items():
            if base not in self.mons:
                self.mons[base] = OllamaMonitor(base=base, use_log=False, pid=pid)
            self.mons[base].pid = pid
        for base in list(self.mons):
            if base != self.main.base and base not in self._found:
                del self.mons[base]

        # Runner-Prozesse der jeweiligen Server-Instanz zuordnen
        by_pid = {m.pid: m.base for m in self.mons.values() if m.pid}
        runners = {}
        for p in procs.values():
            if "ollama" in p["cmd"].lower() and " runner" in p["cmd"].lower():
                cur, base = p["ppid"], None
                for _ in range(8):
                    if cur in by_pid:
                        base = by_pid[cur]
                        break
                    cur = procs[cur]["ppid"] if cur in procs else 0
                runners.setdefault(base or self.main.base, []).append(
                    {**parse_runner(p["cmd"]), "pid": p["pid"], "cpu": round(p["cpu"]),
                     "ram_gb": round(p["rss_mb"] / 1024, 1)})

        insts, rows = [], []
        for base, mon in sorted(self.mons.items(), key=lambda kv: kv[0] != self.main.base):
            row, st = mon.poll(procs)
            if base != self.main.base and not st.get("erreichbar"):
                continue
            rule, parent = self._owner(mon.pid, procs, assign) if mon.pid else (None, "")
            st["haupt"] = base == self.main.base
            if mon.pid in procs:
                st["befehl"] = procs[mon.pid]["cmd"][:120]
            st["gestartet_von"] = rule or parent or ("Ollama-App / Dienst" if st["haupt"] else "")
            st["runner"] = runners.get(base, [])
            if st["quelle"] == "Umgebung" and mon.pid:
                st["quelle"] = f"Prozess-Umgebung (PID {mon.pid})"
            insts.append(st)
            if row:
                rows.append(row)
        status = {"instanzen": insts, "zeit": now_str()}
        with self.lock:
            self.status = status
        if not rows:
            return None, status
        agg = {"instanzen": len(rows),
               "modelle": sum(r["modelle"] for r in rows),
               "vram_gb": round(sum(r["vram_gb"] for r in rows), 1),
               "ram_gb": round(sum(r["ram_gb"] for r in rows), 1),
               "req": sum(r["req"] for r in rows), "fehler": sum(r["fehler"] for r in rows)}
        d = [r for r in rows if r["dauer_s"] is not None]
        agg["dauer_s"] = d[0]["dauer_s"] if d else None
        agg["dauer_max_s"] = max((r["dauer_max_s"] for r in d), default=None)
        return agg, status

    def get_status(self):
        with self.lock:
            return dict(self.status)


# --------------------------------------------------------------------------- Web-Dashboard

STAMP_RE = re.compile(r"^\d{8}-\d{6}$")
MAX_POINTS = 2000
MAX_BODY = 256 * 1024
MAX_STREAMS = 8
stop_streams = threading.Event()


def list_sessions(logdir):
    out = []
    for f in sorted(Path(logdir).glob("samples-*.csv"), reverse=True):
        stamp = f.stem[len("samples-"):]
        if STAMP_RE.match(stamp):
            st = f.stat()
            out.append({"id": stamp, "size": st.st_size, "mtime": st.st_mtime})
    return out


def _tools_from_rows(columns, rows):
    """Werte je Dienst: neues Format (Spalte tools_json) oder altes (<name>_n/_cpu/_ram_mb)."""
    tools = []
    if "tools_json" in columns:
        ti = columns.index("tools_json")
        for row in rows:
            try:
                d = json.loads(row[ti] or "{}")
            except ValueError:
                d = {}
            tools.append(d if isinstance(d, dict) else {})
        return tools
    old = [c[:-4] for c in columns if c.endswith("_cpu") and f"{c[:-4]}_n" in columns]
    for row in rows:
        d = {}
        for g in old:
            try:
                d[g] = {"n": int(float(row[columns.index(g + "_n")] or 0)),
                        "cpu": float(row[columns.index(g + "_cpu")] or 0),
                        "ram": float(row[columns.index(g + "_ram_mb")] or 0)}
            except ValueError:
                pass
        tools.append(d)
    return tools


def _read_csv_from(path, offset, columns=None):
    """Liest vollstaendige Zeilen ab Byte-Offset. -> (columns, rows, neuer_offset)"""
    rows = []
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            chunk = f.read()
    except OSError:
        return columns or [], rows, offset
    end = chunk.rfind(b"\n")
    if end < 0:
        return columns or [], rows, offset
    chunk = chunk[:end + 1]
    reader = csv.reader(chunk.decode("utf-8", errors="replace").splitlines(), delimiter=";")
    if columns is None:
        columns = next(reader, [])
    rows = [r for r in reader if len(r) == len(columns)]
    return columns, rows, offset + len(chunk)


def _read_lines_from(path, offset, keep=1000):
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            chunk = f.read()
    except OSError:
        return [], offset
    end = chunk.rfind(b"\n")
    if end < 0:
        return [], offset
    chunk = chunk[:end + 1]
    lines = chunk.decode("utf-8", errors="replace").splitlines()
    return lines[-keep:], offset + len(chunk)


def read_session(logdir, stamp, rule_order):
    logdir = Path(logdir)
    csv_path = logdir / f"samples-{stamp}.csv"
    ev_path = logdir / f"events-{stamp}.log"
    meta_path = logdir / f"meta-{stamp}.json"
    columns, rows, coff = _read_csv_from(csv_path, 0)
    total = len(rows)
    if total > MAX_POINTS:  # gleichmaessig ausduennen, letzte Zeile behalten
        step = total / MAX_POINTS
        rows = [rows[int(i * step)] for i in range(MAX_POINTS - 1)] + [rows[-1]]
    tools = _tools_from_rows(columns, rows)
    events, eoff = _read_lines_from(ev_path, 0)
    meta = {}
    try:
        with open(meta_path, encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        pass
    return {"id": stamp, "columns": columns, "rows": rows, "total_rows": total,
            "tools": tools, "events": events, "meta": meta, "rule_order": rule_order,
            "offsets": {"csv": coff, "ev": eoff}}


def process_table(cfg, limit=400):
    procs = list_processes()
    _, _, assign = classify(procs, compile_rules(cfg))
    out = []
    for p in sorted(procs.values(), key=lambda p: (p["cpu"], p["rss_mb"]), reverse=True):
        if p["pid"] == os.getpid():
            continue
        out.append({"pid": p["pid"], "ppid": p["ppid"], "cpu": round(p["cpu"], 1),
                    "ram": round(p["rss_mb"]), "etime": p["etime"],
                    "name": short_name(p["cmd"]), "cmd": p["cmd"][:500],
                    "regel": assign.get(p["pid"])})
    return out[:limit]


def make_handler(logdir, port, store, ollama_status):
    import http.server
    import urllib.parse

    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    stream_lock = threading.Lock()
    stream_count = [0]
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "scan_watchdog"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json"):
            if not isinstance(body, (str, bytes)):
                body = json.dumps(body, ensure_ascii=False)
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype if ctype != "application/json"
                             else "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; "
                             "style-src 'unsafe-inline'; connect-src 'self'; img-src data:; "
                             "frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(data)

        def _host_ok(self):
            # Schutz gegen DNS-Rebinding: nur lokale Host-Header
            return self.headers.get("Host", "") in allowed_hosts

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, "forbidden", "text/plain")
            u = urllib.parse.urlparse(self.path)
            q = urllib.parse.parse_qs(u.query)
            if u.path == "/":
                return self._send(200, DASHBOARD_HTML, "text/html; charset=utf-8")
            if u.path == "/api/sessions":
                return self._send(200, list_sessions(logdir))
            if u.path == "/api/data":
                stamp = (q.get("s") or [""])[0]
                if not STAMP_RE.match(stamp):
                    return self._send(400, {"error": "bad session"})
                order = [r["name"] for r in store.get()["regeln"]]
                return self._send(200, read_session(logdir, stamp, order))
            if u.path == "/api/rules":
                return self._send(200, {"config": store.get(), "path": str(store.path),
                                        "error": store.error, "defaults": default_config()})
            if u.path == "/api/processes":
                return self._send(200, process_table(store.get()))
            if u.path == "/api/laeufe":
                tr = RUNS.get("tracker")
                offen = (tr.snapshot() + [tr._record({**r, "ende": r.get("zuletzt") or r.get("start")}, "offen")
                                          for r in tr.pending]) if tr else read_open_runs(logdir)
                return self._send(200, {"laeufe": read_runs(logdir), "offen": offen,
                                        "pfad": str(Path(logdir) / "laeufe.jsonl")})
            if u.path in ("/api/laeufe.csv", "/api/laeufe.jsonl"):
                f = Path(logdir) / u.path.rsplit("/", 1)[1]
                data = f.read_bytes() if f.exists() else b""
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8" if f.suffix == ".csv"
                                 else "application/x-ndjson; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{f.name}"')
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)
                return None
            if u.path == "/api/diag":
                stamp = (q.get("s") or [""])[0]
                if not STAMP_RE.match(stamp):
                    return self._send(400, {"error": "bad session"})
                try:
                    off = int((q.get("off") or ["-1"])[0])
                except ValueError:
                    off = -1
                f = Path(logdir) / f"diagnose-{stamp}.log"
                if not f.exists():
                    return self._send(200, {"lines": [], "off": 0, "vorhanden": False})
                size = f.stat().st_size
                if off < 0 or off > size:            # Erstaufruf: nur das Ende der Datei
                    off = max(0, size - 400 * 1024)
                    lines, noff = _read_lines_from(f, off, keep=4000)
                    if off > 0 and lines:
                        lines = lines[1:]                  # erste Zeile evtl. angeschnitten
                else:
                    lines, noff = _read_lines_from(f, off, keep=4000)
                return self._send(200, {"lines": lines, "off": noff, "vorhanden": True})
            if u.path == "/api/ollama":
                return self._send(200, {**ollama_status(), "beschreibungen": OLLAMA_SETTINGS})
            if u.path == "/api/stream":
                stamp = (q.get("s") or [""])[0]
                if not STAMP_RE.match(stamp):
                    return self._send(400, {"error": "bad session"})
                try:
                    co = int((q.get("co") or ["0"])[0])
                    eo = int((q.get("eo") or ["0"])[0])
                except ValueError:
                    return self._send(400, {"error": "bad offset"})
                return self._stream(stamp, max(co, 0), max(eo, 0))
            return self._send(404, "not found", "text/plain")

        def _stream(self, stamp, co, eo):
            """Server-Sent Events: schickt nur NEUE Zeilen/Ereignisse (kein Neuladen der Seite)."""
            with stream_lock:
                if stream_count[0] >= MAX_STREAMS:
                    return self._send(503, {"error": "too many streams"})
                stream_count[0] += 1
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                csv_path = Path(logdir) / f"samples-{stamp}.csv"
                ev_path = Path(logdir) / f"events-{stamp}.log"
                columns, _, _ = _read_csv_from(csv_path, 0)
                last_ping = last_sess = time.time()

                def send(evt, data):
                    msg = f"event: {evt}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
                    self.wfile.write(msg.encode("utf-8"))
                    self.wfile.flush()

                send("hello", {"co": co, "eo": eo})
                while not stop_streams.is_set():
                    _, rows, nco = _read_csv_from(csv_path, co, columns)
                    if nco != co:
                        co = nco
                        if rows:
                            send("rows", {"rows": rows, "tools": _tools_from_rows(columns, rows),
                                          "co": co})
                    lines, neo = _read_lines_from(ev_path, eo, keep=500)
                    if neo != eo:
                        eo = neo
                        if lines:
                            send("events", {"lines": lines, "eo": eo})
                    now = time.time()
                    if now - last_sess > 5:
                        last_sess = now
                        sess = list_sessions(logdir)
                        if sess and sess[0]["id"] != stamp:
                            send("session", {"newest": sess[0]["id"]})
                    if now - last_ping > 15:
                        last_ping = now
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                    stop_streams.wait(1.0)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                with stream_lock:
                    stream_count[0] -= 1

        def do_POST(self):
            # CSRF-Schutz: lokaler Host, kein fremder Origin, eigener Header (erzwingt
            # CORS-Preflight, den dieser Server nie beantwortet), JSON-Body
            if not self._host_ok():
                return self._send(403, {"error": "forbidden"})
            origin = self.headers.get("Origin")
            if origin and origin not in allowed_origins:
                return self._send(403, {"error": "bad origin"})
            if self.headers.get("X-Watchdog") != "1":
                return self._send(403, {"error": "missing header"})
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._send(415, {"error": "json only"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = 0
            if n <= 0 or n > MAX_BODY:
                return self._send(413, {"error": "body size"})
            try:
                body = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "invalid json"})

            path = self.path.split("?")[0]
            if path == "/api/rules":
                errs = store.save(body)
                if errs:
                    return self._send(422, {"ok": False, "errors": errs})
                return self._send(200, {"ok": True, "config": store.get()})
            if path == "/api/rules/test":
                cfg, errs = normalize_rules(body)
                if cfg is None:
                    return self._send(422, {"ok": False, "errors": errs})
                return self._send(200, {"ok": not errs, "errors": errs,
                                        "processes": process_table(cfg)})
            if path == "/api/rules/reset":
                store.reset()
                return self._send(200, {"ok": True, "config": store.get()})
            return self._send(404, {"error": "not found"})

    return Handler


def start_web(logdir, port, store, open_browser=True, background=True, monitor=None):
    import http.server
    import webbrowser

    if monitor is not None:          # Watchdog laeuft: dessen letzte Messung verwenden
        ollama_status = monitor.get_status
    else:                            # nur Dashboard: bei Bedarf selbst abfragen (max. alle 5 s)
        own = {"mon": None, "t": 0.0}
        own_lock = threading.Lock()

        def ollama_status():
            with own_lock:
                if own["mon"] is None:
                    own["mon"] = OllamaHub()
                if time.time() - own["t"] > 5:
                    procs = list_processes()
                    _, _, assign = classify(procs, compile_rules(store.get()))
                    own["mon"].poll(procs, assign)
                    own["t"] = time.time()
                return own["mon"].get_status()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port),
                                          make_handler(logdir, port, store, ollama_status))
    srv.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"
    if background:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    return srv, url


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>scan_watchdog</title>
<style>
:root{
  color-scheme:light;
  --page:#f5f5f4; --surface:#ffffff; --ink:#191919; --ink2:#666666; --ink3:#8a8a8a;
  --grid:#e9e9e9; --axis:#c2c2c2; --ring:rgba(11,11,11,.09); --soft:#f7f7f6;
  --s1:#257de0; --s2:#f47230; --s3:#00b894; --s4:#f2a600;
  --s5:#ee7fac; --s6:#008a17; --s7:#6a4ce2; --s8:#ec4647;
  --good:#0aac23; --warn:#e7a300; --serious:#f18a59; --crit:#dc3c3d;
  --sleep:rgba(220,60,61,.10);
  --k0:#d4d4d4; --k1:#9dc8f7; --k2:#519ced; --k3:#2370cd; --k4:#0f4a96;
  --shadow:0 1px 2px rgba(0,0,0,.04);
}
@media (prefers-color-scheme: dark){
  :root{
    color-scheme:dark;
    --page:#0d0d0d; --surface:#181818; --ink:#efefef; --ink2:#a3a3a3; --ink3:#7d7d7d;
    --grid:#2c2c2c; --axis:#474747; --ring:rgba(255,255,255,.09); --soft:#1f1f1f;
    --s1:#338ced; --s2:#e76624; --s3:#00a888; --s4:#d28e05;
    --s5:#e24d8b; --s6:#0aac23; --s7:#9887ef; --s8:#eb6263;
    --warn:#f2b51f;
    --sleep:rgba(235,98,99,.16);
    --k0:#4a4a4a; --k1:#1b4f8f; --k2:#1f6fd1; --k3:#3d8ef0; --k4:#74b0f5;
    --shadow:none;
  }
}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
[hidden]{display:none!important}
button{cursor:pointer}
select,button{font:inherit;color:var(--ink);background:var(--surface);border:1px solid var(--ring);border-radius:8px;padding:5px 9px}
input:focus,textarea:focus,select:focus,button:focus-visible{outline:2px solid var(--s1);outline-offset:1px}

/* Kopf */
header{position:sticky;top:0;z-index:5;background:var(--surface);border-bottom:1px solid var(--ring)}
.bar1{display:flex;align-items:center;gap:14px;flex-wrap:wrap;padding:10px 24px 0;max-width:1440px;margin:0 auto}
.bar1 h1{font-size:16px;margin:0;font-weight:650;letter-spacing:-.01em}
.bar1 h1 span{color:var(--ink3);font-weight:400}
.ctl{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-left:auto;font-size:13px;color:var(--ink2)}
.live{font-size:12px;color:var(--ink2);white-space:nowrap}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:var(--axis);vertical-align:1px}
.dot.on{background:var(--good)}
.tabs{display:flex;gap:2px;padding:6px 24px 0;max-width:1440px;margin:0 auto;overflow-x:auto}
.tabs button{border:none;border-radius:0;background:transparent;color:var(--ink2);padding:8px 12px 10px;
  border-bottom:2px solid transparent;font-weight:500;white-space:nowrap}
.tabs button:hover{color:var(--ink)}
.tabs button.on{color:var(--ink);border-bottom-color:var(--s1);font-weight:650}
main{padding:20px 24px 48px;max-width:1440px;margin:0 auto}

/* Karten + Raster */
.grid{display:grid;gap:14px;margin-top:14px}
.grid.g2{grid-template-columns:repeat(auto-fit,minmax(480px,1fr));align-items:start}
.sub{font-size:12px;color:var(--ink2)}
main > .card, main > details.card{margin-top:14px}
main > :first-child{margin-top:0}
.card{background:var(--surface);border:1px solid var(--ring);border-radius:14px;padding:14px 16px;position:relative;box-shadow:var(--shadow)}
.card.wide{grid-column:1/-1}
.ch{display:flex;align-items:center;gap:10px;justify-content:space-between;flex-wrap:wrap}
.card h2{font-size:14px;margin:0;font-weight:650}
.card .sub{font-size:12px;color:var(--ink2);margin:2px 0 6px}
details.card > summary{font-weight:650;font-size:14px;cursor:pointer}
details.card[open] > summary{margin-bottom:4px}
.section-h{font-size:13px;font-weight:650;color:var(--ink2);text-transform:uppercase;letter-spacing:.04em;margin:26px 0 0}
.empty{color:var(--ink2);padding:60px 20px;text-align:center}
.dim{color:var(--ink2)} .small{font-size:12px} .pad{padding:10px 0}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.strong{font-weight:600}
button.link{border:none;background:none;color:var(--s1);padding:0 2px;font-size:12px;font-weight:600;white-space:nowrap}
button.link:hover{text-decoration:underline}

/* Kennzahlen */
.kpis{display:grid;grid-template-columns:repeat(auto-fill,minmax(178px,1fr));gap:12px}
.kpi{background:var(--surface);border:1px solid var(--ring);border-radius:14px;padding:12px 14px 11px;box-shadow:var(--shadow);min-width:0}
.kpi .k{font-size:12px;color:var(--ink2);font-weight:500}
.kpi .v{font-size:22px;font-weight:650;margin-top:3px;letter-spacing:-.01em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:flex;align-items:center;gap:7px}
.kpi .v .ic{font-style:normal;font-size:13px}
.kpi .s{font-size:12px;color:var(--ink2);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kpis.compact{margin-top:12px;grid-template-columns:repeat(auto-fill,minmax(190px,1fr))}
.kpis.compact .kpi{background:var(--soft);box-shadow:none}
.kpis.compact .kpi .v{font-size:17px}

/* Auffaelligkeiten */
.issues{display:grid;gap:8px;margin-top:6px}
.issue{display:flex;gap:10px;align-items:flex-start;font-size:13px;background:var(--soft);border:1px solid var(--ring);border-radius:10px;padding:9px 12px}
.issue .ic{font-style:normal;font-size:12px;font-weight:700;width:12px;flex:none;margin-top:1px;text-align:center}
.issue > span{flex:1}
.allok{display:flex;align-items:center;gap:8px;color:var(--good);font-weight:600;padding:18px 4px}
.badge{display:inline-flex;align-items:center;gap:6px}
.badge i{font-style:normal;font-size:12px}

/* Tabellen */
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:6px;font-variant-numeric:tabular-nums}
th{font-size:12px;font-weight:600;color:var(--ink2);text-align:left;padding:6px 10px;border-bottom:1px solid var(--ring);white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid var(--grid);text-align:left;white-space:nowrap}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover td{background:var(--soft)}
.tablewrap{overflow:auto;max-height:460px}
table.svc tr.ended td{color:var(--ink2)}
.chip{display:inline-flex;align-items:center;gap:7px;font-weight:600}
.chip b{width:10px;height:10px;border-radius:3px;display:inline-block}
.tag{display:inline-block;margin-left:8px;font-size:11px;font-weight:600;color:var(--good);border:1px solid currentColor;border-radius:999px;padding:0 6px;vertical-align:1px}
.bar{display:inline-block;width:64px;height:6px;border-radius:3px;background:var(--grid);margin-right:8px;vertical-align:1px;overflow:hidden}
.bar i{display:block;height:100%;border-radius:3px}

/* Diagramme */
.plot{position:relative}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--ink2);margin:4px 0 2px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend b{display:inline-block;width:14px;height:2px;border-radius:1px}
.legend .sl{width:12px;height:10px;background:var(--sleep);border-radius:2px}
.legend b.sq,.tip b.sq{width:10px;height:10px;border-radius:2px}
svg{display:block;width:100%;overflow:visible}
svg text{fill:var(--ink2);font-size:11px;font-variant-numeric:tabular-nums}
.tip{position:absolute;pointer-events:none;background:var(--surface);border:1px solid var(--ring);border-radius:8px;padding:6px 9px;font-size:12px;box-shadow:0 4px 14px rgba(0,0,0,.14);display:none;z-index:3;min-width:150px}
.tip .t{color:var(--ink2);margin-bottom:3px}
.tip .r{display:flex;align-items:center;gap:7px;white-space:nowrap}
.tip .r b{display:inline-block;width:12px;height:2px}
.tip .r strong{font-variant-numeric:tabular-nums}
.tip .r span{color:var(--ink2)}
.seg{display:inline-flex;gap:2px;background:var(--soft);border:1px solid var(--ring);border-radius:9px;padding:2px;flex-wrap:wrap}
.seg button{border:none;background:transparent;padding:4px 11px;border-radius:7px;font-size:12px;color:var(--ink2)}
.seg button.on{background:var(--surface);color:var(--ink);font-weight:600;box-shadow:0 0 0 1px var(--ring)}

/* Ereignisse */
.evtools{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:8px 0 6px}
.evtools input[type=search]{max-width:280px}
.evlist{overflow:auto;font-size:12.5px}
.evlist.short{max-height:300px}
.evlist.long{max-height:calc(100vh - 260px);min-height:300px}
.evrow{display:flex;gap:12px;padding:5px 2px;border-bottom:1px solid var(--grid)}
.evrow:last-child{border-bottom:none}
.evt{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--ink3);flex:none}
.evm{white-space:pre-wrap;word-break:break-word}
.ev-sleep .evm{color:var(--crit);font-weight:600}
.ev-warn .evm{color:var(--serious)}
.ev-dim .evm{color:var(--ink2)}

/* Laeufe */
.runctl{display:flex;gap:14px;align-items:center;flex-wrap:wrap;font-size:13px;color:var(--ink2)}
.runctl .dl{margin-left:auto;font-size:12px}
.runctl a{color:var(--s1);text-decoration:none;font-weight:600}
.runctl a:hover{text-decoration:underline}
#tab-lf > .card{margin-top:14px}
.tablewrap.tall{max-height:640px}
tr.clickable{cursor:pointer}
tr.note td:nth-child(5){color:var(--serious)}
tr.detail td{background:var(--soft);white-space:normal}
.rundet{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;font-size:12.5px;padding:4px 2px}
.rundet .mono{word-break:break-all}
.evlist.diag{font-size:12px}
.evrow .lvl{flex:none;width:44px;font-size:11px;font-weight:700;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--ink3)}
.evrow.lv-warn .lvl,.evrow.lv-warn .evm{color:var(--serious)}
.evrow.lv-info .lvl{color:var(--s1)}
.evrow.lv-debug .evm{color:var(--ink2)}

/* Ollama */
.instsw{display:flex;gap:8px;flex-wrap:wrap}
.instsw .inst{display:flex;align-items:center;gap:4px;padding:8px 12px;border-radius:10px;background:var(--surface);border:1px solid var(--ring);text-align:left}
.instsw .inst.on{border-color:var(--s1);box-shadow:0 0 0 1px var(--s1)}
.instsw + .sub{margin:8px 0 0}
#tab-ol .card{margin-top:14px}
.ometa{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--ink2);margin:4px 0 2px}
.kv{display:grid;gap:0;margin-top:4px}
.kvrow{display:flex;gap:12px;justify-content:space-between;align-items:flex-start;padding:7px 0;border-bottom:1px solid var(--grid)}
.kvrow:last-child{border-bottom:none}
.kvrow .kk{font-size:12.5px;font-weight:600;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.kvrow .kd{font-size:12px;color:var(--ink2);max-width:46ch}
.kvrow .kvv{font-size:12.5px;color:var(--ink3);text-align:right;max-width:45%;word-break:break-word}
.kvrow.set .kvv{color:var(--ink);font-weight:600}
.pre{white-space:pre-wrap;margin-top:6px}
details > summary{cursor:pointer}

/* Regeln */
button.primary{background:var(--s1);border-color:var(--s1);color:#fff;font-weight:600}
button.primary:disabled{opacity:.45;cursor:default}
button.ghost{background:transparent}
button.icon{padding:3px 8px;min-width:30px}
input[type=text],input[type=search],textarea{font:inherit;color:var(--ink);background:var(--surface);border:1px solid var(--ring);border-radius:8px;padding:6px 9px;width:100%}
textarea{font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical;min-height:62px;background:var(--soft)}
.rulebar{position:sticky;top:96px;z-index:4;display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:var(--surface);border:1px solid var(--ring);border-radius:14px;padding:10px 14px;margin-bottom:12px}
.rulebar .msg{flex:1;min-width:220px;font-size:13px}
.msg .err{color:var(--crit)} .msg .ok{color:var(--good)} .msg .dirty{color:var(--serious);font-weight:600}
.hint{font-size:12px;color:var(--ink2);margin:2px 0 10px}
.hint code{font:12px ui-monospace,Menlo,monospace;background:var(--soft);padding:1px 5px;border-radius:4px;border:1px solid var(--ring)}
.rules{display:grid;gap:10px}
.rule{background:var(--surface);border:1px solid var(--ring);border-radius:14px;padding:10px 14px;border-left:4px solid var(--c)}
.rule.off{opacity:.6}
.rule .top{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.rule .top input[type=text]{width:200px;font-weight:600}
.rule .top label{font-size:13px;display:inline-flex;gap:5px;align-items:center;white-space:nowrap}
.rule .hits{font-size:12px;color:var(--ink2);margin-left:auto;white-space:nowrap}
.rule .hits strong{color:var(--ink)}
.rule .cols{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px}
.rule .cols .k{font-size:12px;color:var(--ink2);margin-bottom:3px}
.rule .acts{display:flex;gap:4px}
.proctools{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:6px 0}
.proctools input[type=search]{max-width:320px}
.proctools .hint{margin:0}
.procs td.cmd{max-width:560px;overflow:hidden;text-overflow:ellipsis;font:11px ui-monospace,Menlo,monospace;color:var(--ink2)}
.procs td.nm{font-weight:600}
.section{margin-top:16px}
.section > h2{font-size:15px;margin:0 0 2px}
@media (max-width:760px){.rule .cols{grid-template-columns:1fr} .grid.g2{grid-template-columns:1fr} .bar1,.tabs,main{padding-left:14px;padding-right:14px}}

</style>
</head>
<body>
<header>
  <div class="bar1">
    <h1>scan_watchdog <span>· Mac-Monitor</span></h1>
    <span class="live" id="live"><span class="dot"></span>–</span>
    <span class="ctl" id="ovctl">
      <label>Sitzung <select id="sess"></select></label>
      <label>Zeitraum <select id="range">
        <option value="900">letzte 15 min</option>
        <option value="3600">letzte Stunde</option>
        <option value="21600">letzte 6 h</option>
        <option value="0" selected>alles</option>
      </select></label>
    </span>
  </div>
  <nav class="tabs" role="tablist">
    <button data-tab="ov" class="on" role="tab">Übersicht</button>
    <button data-tab="hw" role="tab">Hardware</button>
    <button data-tab="ol" role="tab">Ollama</button>
    <button data-tab="lf" role="tab">Läufe</button>
    <button data-tab="ev" role="tab">Log</button>
    <button data-tab="rules" role="tab">Regeln</button>
  </nav>
</header>
<main id="tab-ov"><div class="empty">Lade …</div></main>
<main id="tab-hw" hidden></main>
<main id="tab-ol" hidden></main>
<main id="tab-lf" hidden></main>
<main id="tab-ev" hidden></main>
<main id="rules" hidden></main>

<script>
"use strict";
const $ = (s, el=document) => el.querySelector(s);
const NS = "http://www.w3.org/2000/svg";
const SLOTS = 8;
let state = {sessions:[], data:null, sel:null, ruleOrder:[], tab:"ov", view:null, dirty:false, coreMode:"now", ollama:null};
// feste Farbe je Dienst: Reihenfolge der Regeln, danach unbekannte Namen aus alten Logs
function colorOf(g){
  let order = state.ruleOrder.slice();
  if (state.data) for (const x of state.data.groups) if (!order.includes(x)) order.push(x);
  const i = order.indexOf(g);
  return `var(--s${((i < 0 ? 0 : i) % SLOTS) + 1})`;
}

function el(tag, attrs={}, text){
  const e = document.createElement(tag);
  for (const [k,v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
}
function sv(tag, attrs={}){
  const e = document.createElementNS(NS, tag);
  for (const [k,v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}
function parseTime(s){ return new Date(s.replace(" ", "T")).getTime(); }
function hhmm(t){ const d=new Date(t); return d.toTimeString().slice(0,5); }
function hhmmss(t){ const d=new Date(t); return d.toTimeString().slice(0,8); }
function num(v){ if (v===""||v===undefined||v===null) return null; const n=+String(v).replace(",","."); return isFinite(n)?n:null; }
function fmt(v, unit, d){ if (v===null) return "–"; return v.toFixed(d) + unit; }
function niceMax(v){            // Maximum, das sich sauber in 4 Schritte teilt
  if (v<=0) return 1;
  const st = v/4, p = Math.pow(10, Math.floor(Math.log10(st)));
  for (const m of [1,2,2.5,5,10]) if (m*p >= st) return 4*m*p;
  return 40*p;
}

/* ---------------------------------------------------------------- Diagramm-Bausteine */
// Ein Panel zeichnet sich bei neuen Daten neu - aber nie, waehrend die Maus darueber ist
// (sonst verschwindet der Tooltip). Die Seite selbst wird nie neu geladen.
class Panel {
  constructor(card, build){
    this.host = el("div",{class:"plot"}); card.append(this.host);
    this.build = build; this.pending = false;
    this.host.addEventListener("pointerleave", () => { if (this.pending){ this.pending = false; this.draw(true); } });
  }
  draw(force){
    if (!force && this.host.matches(":hover")){ this.pending = true; return; }
    this.build(this.host);
  }
}

function legendEl(items){
  const legend = el("div", {class:"legend"});
  for (const it of items){
    const sp = el("span"); const b = el("b", it.cls ? {class:it.cls} : {});
    if (it.color) b.style.background = it.color;
    sp.append(b, document.createTextNode(it.name)); legend.append(sp);
  }
  return legend;
}

function placeTip(tip, host, ev){
  tip.style.display = "block";
  const cr = host.getBoundingClientRect();
  let left = ev.clientX - cr.left + 14;
  if (left + tip.offsetWidth > cr.width - 6) left = ev.clientX - cr.left - tip.offsetWidth - 14;
  tip.style.left = left + "px";
  tip.style.top = Math.max(0, ev.clientY - cr.top - 10) + "px";
}

function lineChart(host, cfg){
  const {times, series, unit, digits, yMax, sleeps, refLine} = cfg;
  const items = series.length > 1 ? series.map(s => ({name:s.name, color:s.color})) : [];
  if (sleeps.length) items.push({name:"Ruhezustand", cls:"sl"});
  const kids = [legendEl(items)];

  const W = Math.max(host.clientWidth || 500, 300), H = 210;
  const m = {l:46, r: series.length > 1 ? 96 : 16, t:10, b:24};
  const iw = W-m.l-m.r, ih = H-m.t-m.b;
  const svg = sv("svg", {viewBox:`0 0 ${W} ${H}`, height:H, role:"img", "aria-label": cfg.title});
  kids.push(svg);
  const tip = el("div",{class:"tip"}); kids.push(tip);
  host.replaceChildren(...kids);
  const hasData = series.some(s => s.values.some(v => v !== null));
  if (!times.length || !hasData){
    const t = sv("text",{x:W/2, y:H/2, "text-anchor":"middle"}); t.textContent = cfg.empty || "keine Daten";
    svg.append(t); return;
  }

  const t0 = times[0], t1 = Math.max(times[times.length-1], t0+1000);
  let vmax = refLine ? refLine.value : 0;
  for (const s of series) for (const v of s.values) if (v!==null && v>vmax) vmax=v;
  let ymax = yMax && yMax >= vmax ? yMax : niceMax(vmax*1.05);
  if (cfg.integer) ymax = Math.max(4, Math.ceil(Math.max(vmax, yMax || 0)/4)*4);
  const stepDec = (ymax/4) >= 1 ? (Number.isInteger(ymax/4) ? 0 : 1) : (ymax/4) >= 0.1 ? 1 : 2;
  const x = t => m.l + (t-t0)/(t1-t0)*iw;
  const y = v => m.t + ih - v/ymax*ih;

  for (const [a,b] of sleeps){
    if (b < t0 || a > t1) continue;
    const xa = x(Math.max(a,t0)), xb = x(Math.min(b,t1));
    svg.append(sv("rect", {x:xa, y:m.t, width:Math.max(xb-xa,2), height:ih, fill:"var(--sleep)"}));
  }
  for (let i=0;i<=4;i++){
    const v = ymax*i/4, yy = y(v);
    const ln = sv("line",{x1:m.l,x2:m.l+iw,y1:yy,y2:yy});
    ln.style.stroke = i===0 ? "var(--axis)" : "var(--grid)"; ln.style.strokeWidth = 1;
    svg.append(ln);
    const tx = sv("text",{x:m.l-6,y:yy+4,"text-anchor":"end"});
    tx.textContent = (Number.isInteger(v) ? v.toFixed(0) : v.toFixed(stepDec)) + unit; svg.append(tx);
  }
  if (refLine){
    const yy = y(refLine.value);
    const ln = sv("line",{x1:m.l,x2:m.l+iw,y1:yy,y2:yy});
    ln.style.stroke = "var(--crit)"; ln.style.strokeWidth = 1; ln.style.strokeDasharray = "4 4";
    const tx = sv("text",{x:m.l+iw-4,y:yy-5,"text-anchor":"end"}); tx.textContent = refLine.label;
    svg.append(ln, tx);
  }
  const ticks = Math.min(6, Math.max(2, Math.floor(iw/110)));
  for (let i=0;i<=ticks;i++){
    const t = t0 + (t1-t0)*i/ticks;
    const tx = sv("text",{x:x(t),y:H-6,"text-anchor": i===0?"start":(i===ticks?"end":"middle")});
    tx.textContent = hhmm(t); svg.append(tx);
  }
  const gapLimit = gapLimitOf(times);
  const ends = [];
  for (const s of series){
    let d = "", pen = false;
    for (let i=0;i<times.length;i++){
      const v = s.values[i];
      if (v===null || (i>0 && times[i]-times[i-1] > gapLimit)) { pen = false; if (v===null) continue; }
      d += (pen ? "L" : "M") + x(times[i]).toFixed(1) + "," + y(v).toFixed(1);
      pen = true;
    }
    const p = sv("path",{d, fill:"none"});
    p.style.stroke = s.color; p.style.strokeWidth = 2;
    p.style.strokeLinejoin = "round"; p.style.strokeLinecap = "round";
    svg.append(p);
    for (let i=s.values.length-1;i>=0;i--) if (s.values[i]!==null){ ends.push({s, yy:y(s.values[i])}); break; }
  }
  if (series.length > 1 && series.length <= 5){
    ends.sort((a,b)=>a.yy-b.yy);
    for (let i=1;i<ends.length;i++) if (ends[i].yy - ends[i-1].yy < 13) ends[i].yy = ends[i-1].yy + 13;
    for (const e of ends){
      const tx = sv("text",{x:m.l+iw+8, y:e.yy+4});
      tx.textContent = e.s.name.length>13 ? e.s.name.slice(0,12)+"…" : e.s.name;
      tx.style.fill = "var(--ink)"; svg.append(tx);
    }
  }

  const vline = sv("line",{y1:m.t,y2:m.t+ih,visibility:"hidden"});
  vline.style.stroke = "var(--axis)"; vline.style.strokeWidth = 1; svg.append(vline);
  const dots = series.map(s => { const c = sv("circle",{r:4,visibility:"hidden"});
    c.style.fill = s.color; c.style.stroke = "var(--surface)"; c.style.strokeWidth = 2; svg.append(c); return c; });
  const hit = sv("rect",{x:m.l,y:m.t,width:iw,height:ih,fill:"transparent"});
  svg.append(hit);
  hit.addEventListener("pointermove", ev => {
    const r = svg.getBoundingClientRect();
    const px = (ev.clientX - r.left) * (W / r.width);
    const i = nearestIdx(times, t0 + (px-m.l)/iw*(t1-t0));
    const xx = x(times[i]);
    vline.setAttribute("x1",xx); vline.setAttribute("x2",xx); vline.setAttribute("visibility","visible");
    tip.replaceChildren(el("div",{class:"t"}, hhmmss(times[i])));
    series.forEach((s,k) => {
      const v = s.values[i];
      if (v===null){ dots[k].setAttribute("visibility","hidden"); }
      else { dots[k].setAttribute("cx",xx); dots[k].setAttribute("cy",y(v)); dots[k].setAttribute("visibility","visible"); }
      const row = el("div",{class:"r"}); const b = el("b"); b.style.background = s.color;
      row.append(b, el("strong",{}, fmt(v, unit, digits)), el("span",{}, s.name));
      tip.append(row);
    });
    placeTip(tip, host, ev);
  });
  hit.addEventListener("pointerleave", () => {
    tip.style.display = "none"; vline.setAttribute("visibility","hidden");
    dots.forEach(d => d.setAttribute("visibility","hidden"));
  });
}

function nearestIdx(times, t){
  let lo=0, hi=times.length-1;
  while (hi-lo>1){ const mid=(lo+hi)>>1; if (times[mid]<t) lo=mid; else hi=mid; }
  return (t-times[lo] < times[hi]-t) ? lo : hi;
}
function gapLimitOf(times){
  const dts = []; for (let i=1;i<times.length;i++) dts.push(times[i]-times[i-1]);
  dts.sort((a,b)=>a-b);
  const med = dts.length ? dts[Math.floor(dts.length/2)] : 10000;
  return Math.max(3*med, 30000);
}

/* Heatmap: Auslastung je Kern ueber die Zeit (eine Farbe, hell = wenig, dunkel = viel) */
/* ---------------------------------------------------------------- Kerne */
// Feste, beschriftete Laststufen. "inaktiv" ist bewusst grau (kein Blau), damit sofort
// erkennbar ist, welche Kerne arbeiten. Dieselben Stufen gelten fuer Balken und Heatmap.
const CORE_BINS = [{max:10, label:"inaktiv < 10 %"}, {max:25, label:"10–25 %"},
                   {max:50, label:"25–50 %"}, {max:80, label:"50–80 %"}, {max:1e9, label:"> 80 %"}];
const ACTIVE_AT = 10;
function binIdx(v){ for (let i=0;i<CORE_BINS.length;i++) if (v < CORE_BINS[i].max) return i; return CORE_BINS.length-1; }
function coreColor(v){ return `var(--k${binIdx(v)})`; }
function binLegend(extra){
  const lg = el("div",{class:"legend"});
  for (let i=0;i<CORE_BINS.length;i++){
    const sp = el("span"); const b = el("b",{class:"sq"}); b.style.background = `var(--k${i})`;
    sp.append(b, document.createTextNode(CORE_BINS[i].label)); lg.append(sp);
  }
  for (const x of (extra || [])) lg.append(x);
  return lg;
}
const KIND_NAME = {E:"Effizienz-Kerne", P:"Performance-Kerne", C:"Kerne"};
const KIND_COLOR = {E:"var(--s3)", P:"var(--s1)", C:"var(--s1)"};
function kindsOf(types){ return [...new Set(types)].sort((a,b) => (a==="E"?0:1)-(b==="E"?0:1)); }

/* Balken je Kern: Hoehe = Last, Farbe = Laststufe, gruppiert nach Kerntyp */
function coreBars(host, cfg){
  const {loads, labels, types, mode} = cfg;
  const n = labels.length;
  const W = Math.max(host.clientWidth || 600, 320), H = 230;
  const m = {l:40, r:62, t:42, b:24};
  const iw = W-m.l-m.r, ih = H-m.t-m.b;
  const svg = sv("svg",{viewBox:`0 0 ${W} ${H}`, height:H, role:"img", "aria-label":"Auslastung je CPU-Kern"});
  const tip = el("div",{class:"tip"});
  host.replaceChildren(binLegend(), svg, tip);
  if (!loads || loads.length !== n || !n){
    const t = sv("text",{x:W/2,y:H/2,"text-anchor":"middle"}); t.textContent = "keine Kerndaten (ältere Sitzung oder nicht verfügbar)";
    svg.append(t); return;
  }
  const y = v => m.t + ih - Math.min(100, v)/100*ih;
  for (const v of [0,50,100]){
    const ln = sv("line",{x1:m.l,x2:m.l+iw,y1:y(v),y2:y(v)});
    ln.style.stroke = v===0 ? "var(--axis)" : "var(--grid)"; ln.style.strokeWidth = 1; svg.append(ln);
    const tx = sv("text",{x:m.l-6,y:y(v)+4,"text-anchor":"end"}); tx.textContent = v + "%"; svg.append(tx);
  }
  const th = sv("line",{x1:m.l,x2:m.l+iw,y1:y(ACTIVE_AT),y2:y(ACTIVE_AT)});
  th.style.stroke = "var(--ink2)"; th.style.strokeDasharray = "3 3"; th.style.strokeWidth = 1; svg.append(th);
  const thl = sv("text",{x:m.l+iw+6,y:y(ACTIVE_AT)+4}); thl.textContent = "aktiv ab"; svg.append(thl);
  const thl2 = sv("text",{x:m.l+iw+6,y:y(ACTIVE_AT)+16}); thl2.textContent = "10 %"; svg.append(thl2);

  // Gruppen nebeneinander, mit Abstand dazwischen
  const kinds = []; types.forEach((t,i) => { if (!kinds.length || kinds[kinds.length-1].k !== t) kinds.push({k:t, idx:[]}); kinds[kinds.length-1].idx.push(i); });
  const groupGap = kinds.length > 1 ? 24 : 0;
  const slot = (iw - groupGap*(kinds.length-1)) / n;
  const bw = Math.max(3, Math.min(34, slot - Math.max(2, slot*0.25)));
  let x0 = m.l;
  const pos = new Array(n);
  for (const g of kinds){
    const gx = x0;
    for (const i of g.idx){ pos[i] = x0 + (slot-bw)/2; x0 += slot; }
    const vals = g.idx.map(i => loads[i]);
    const act = vals.filter(v => v >= ACTIVE_AT).length, avg = vals.reduce((a,b)=>a+b,0)/vals.length;
    const head = sv("text",{x:gx, y:14}); head.style.fill = "var(--ink)"; head.style.fontWeight = "600";
    head.textContent = `${KIND_NAME[g.k] || g.k}`;
    const sub = sv("text",{x:gx, y:27});
    sub.textContent = `${act} von ${vals.length} aktiv · Ø ${avg.toFixed(0)} %`;
    svg.append(head, sub);
    x0 += groupGap;
  }
  loads.forEach((v, i) => {
    const h = Math.max(1, Math.min(100, v)/100*ih), x = pos[i], yb = m.t + ih;
    const r = Math.min(4, bw/2, h);
    const d = `M${x},${yb} V${yb-h+r} Q${x},${yb-h} ${x+r},${yb-h} H${x+bw-r} Q${x+bw},${yb-h} ${x+bw},${yb-h+r} V${yb} Z`;
    const p = sv("path",{d}); p.style.fill = coreColor(v); svg.append(p);
    if (n <= 32){
      const tv = sv("text",{x:x+bw/2, y:yb-h-4, "text-anchor":"middle"}); tv.textContent = v.toFixed(0); tv.style.fontSize = "10px";
      svg.append(tv);
    }
    const tl = sv("text",{x:x+bw/2, y:H-8, "text-anchor":"middle"}); tl.textContent = labels[i]; tl.style.fontSize = n > 24 ? "9px" : "10px";
    svg.append(tl);
    const hit = sv("rect",{x:x-(slot-bw)/2, y:m.t, width:slot, height:ih, fill:"transparent"});
    hit.addEventListener("pointermove", ev => {
      tip.replaceChildren(el("div",{class:"t"}, `Kern ${labels[i]} · ${KIND_NAME[types[i]] || types[i]}`));
      const row = el("div",{class:"r"}); const b = el("b",{class:"sq"}); b.style.background = coreColor(v);
      row.append(b, el("strong",{}, v.toFixed(0) + " %"), el("span",{}, mode));
      tip.append(row, el("div",{class:"r"}, el("span",{}, CORE_BINS[binIdx(v)].label)));
      placeTip(tip, host, ev);
    });
    hit.addEventListener("pointerleave", () => { tip.style.display = "none"; });
    svg.append(hit);
  });
}

/* ---------------------------------------------------------------- Ollama */
let ollamaKey = "";
state.olSel = null;
async function loadOllama(){
  if (!state.view || document.hidden) return;
  try {
    const r = await fetch("/api/ollama"); const j = await r.json();
    const key = JSON.stringify({...j, zeit:null});
    if (key === ollamaKey) return;               // nichts geaendert -> nichts neu zeichnen
    ollamaKey = key; state.ollama = j;
    renderOllama();
    if (state.tab === "ov") buildIssues();
  } catch(e) {}
}
setInterval(loadOllama, 10000);

function fmtUntil(iso){
  if (!iso) return "–";
  const d = new Date(iso); if (isNaN(d)) return "–";
  if (d.getFullYear() > 2100) return "nie (bleibt geladen)";
  if (d.getFullYear() < 2000) return "–";
  const min = Math.round((d - Date.now())/60000);
  return hhmm(d.getTime()) + (min >= 0 ? ` (in ${min} min)` : "");
}
const de = n => n === null || n === undefined || n === "" ? "–" : Number(n).toLocaleString("de-DE");
const portOf = url => url.split(":").pop();
function instLabel(j){ return j.haupt ? "Ollama-App" : (j.gestartet_von || "Instanz"); }

function renderOllama(){
  const host = state.view && state.view.ollamaBody; if (!host) return;
  const all = state.ollama;
  const insts = all && all.instanzen ? all.instanzen : [];
  if (!insts.length){ host.replaceChildren(el("div",{class:"empty"},"Lese Ollama aus …")); return; }
  // Auswahl: gemerkte Instanz, sonst die mit geladenem Modell, sonst die Haupt-Instanz
  if (!insts.some(j => j.url === state.olSel)){
    state.olSel = (insts.find(j => (j.modelle || []).length) || insts[0]).url;
  }
  const parts = [];
  if (insts.length > 1){
    const sw = el("div",{class:"instsw", role:"tablist", "aria-label":"Ollama-Instanz"});
    for (const j of insts){
      const b = el("button",{class:"inst" + (j.url === state.olSel ? " on" : ""), role:"tab"});
      const loaded = (j.modelle || []).length;
      const dot = el("span",{class:"dot" + (loaded ? " on" : "")});
      b.append(dot, el("strong",{}, instLabel(j)), el("span",{class:"dim"}, ` · Port ${portOf(j.url)}`),
        el("span",{class:"dim small"}, loaded ? ` · ${j.modelle.map(m => m.name).join(", ")}` : " · kein Modell geladen"));
      b.addEventListener("click", () => { state.olSel = j.url; renderOllama(); });
      sw.append(b);
    }
    parts.push(sw);
    parts.push(el("div",{class:"sub"}, "Manche Tools starten einen eigenen Ollama-Server auf einem freien Port. Jede Instanz hat eigene Modelle und Einstellungen."));
  }
  const j = insts.find(x => x.url === state.olSel) || insts[0];
  parts.push(...renderInstance(j));
  host.replaceChildren(...parts);
}

function renderInstance(j){
  const parts = [];
  const cfg = j.einstellungen || {}, desc = (state.ollama && state.ollama.beschreibungen) || {};
  const models = j.modelle || [];
  const m0 = models[0];

  // Kopf: wer, wo, Version
  const head = card(`${instLabel(j)} · Port ${portOf(j.url)}`, null, {wide:true});
  const meta = el("div",{class:"ometa"});
  meta.append(j.erreichbar ? badge("●","erreichbar","var(--good)") : badge("○","nicht erreichbar","var(--ink2)"),
    el("span",{}, j.version ? "Version " + j.version : ""), el("span",{}, j.url),
    el("span",{}, j.pid ? "PID " + j.pid : ""),
    el("span",{}, j.quelle ? "Einstellungen aus " + j.quelle + (j.konfig_zeit ? ` (Stand ${j.konfig_zeit.replace("T"," ").slice(0,16)})` : "") : "keine Einstellungen gefunden"));
  head.append(meta);
  if (j.befehl) head.append(el("div",{class:"mono small dim"}, j.befehl));
  if (j.fehler) head.append(el("div",{class:"issue lv-warn"}, "Konnte nicht gelesen werden: " + j.fehler));

  // Kennzahlen der Instanz
  const total = (state.data && num(lastVal("ram_total_mb"))) ? num(lastVal("ram_total_mb")) / 1024 : null;
  const k = el("div",{class:"kpis compact"});
  const vram = models.reduce((a,m) => a + (m.vram_gb || 0), 0);
  const par = cfg.OLLAMA_NUM_PARALLEL && cfg.OLLAMA_NUM_PARALLEL !== "0" ? cfg.OLLAMA_NUM_PARALLEL : "1 (Standard)";
  const ka = cfg.OLLAMA_KEEP_ALIVE || "5m (Standard)";
  k.append(
    kpi("Modell im Speicher", m0 ? m0.name : "keins", m0 ? [m0.engine, m0.quant, m0.parameter].filter(Boolean).join(" · ") : "wird bei der ersten Anfrage geladen", m0 ? "good" : "neutral"),
    kpi("Belegt", models.length ? vram.toFixed(1) + " GB" : "–", total && models.length ? `${(vram/total*100).toFixed(0)} % des RAM` : "",
        total && vram > 0.6*total ? "warn" : "neutral"),
    kpi("Kontext", m0 && m0.kontext ? de(m0.kontext) : "–", m0 && m0.kontext_max ? "Modell kann " + de(m0.kontext_max) : "Token je Anfrage"),
    kpi("Parallel", par, "gleichzeitige Anfragen je Modell", +par > 1 ? "info" : "neutral"),
    kpi("Keep-Alive", ka, m0 ? "entlädt " + fmtUntil(m0.bis) : "Modell bleibt so lange geladen"));
  head.append(k);
  parts.push(head);

  // Hinweise
  const hints = j.hinweise || [];
  if (hints.length){
    const hc = card("Einordnung", null, {wide:true});
    const box = el("div",{class:"issues"});
    for (const [lvl, txt] of hints){
      const l = lvl === "ernst" ? "crit" : lvl === "warnung" ? "warn" : "info";
      const r = el("div",{class:"issue lv-" + l}); const i = el("i",{class:"ic"}, LV_ICON[l]); i.style.color = LV[l];
      r.append(i, el("span",{}, txt)); box.append(r);
    }
    hc.append(box); parts.push(hc);
  }

  // Modelle im Speicher + Runner zusammengefuehrt
  const mc = card("Im Speicher", "wie „ollama ps“ – mit dem Runner-Prozess, den Ollama je Modell startet", {wide:true});
  const mt = el("table",{class:"otab"});
  const mh = el("tr"); for (const h of ["Modell","Engine","Quant.","Belegt","auf GPU","Kontext","Runner","entlädt"]) mh.append(el("th",{},h));
  const mhead = el("thead"); mhead.append(mh); const mb = el("tbody"); mt.append(mhead, mb);
  const runners = (j.runner || []).slice();
  for (const m of models){
    const ri = runners.findIndex(r => r.modell === m.name); const r = ri >= 0 ? runners.splice(ri,1)[0] : null;
    const tr = el("tr");
    const gpu = el("td"); gpu.append(m.gpu_pct !== null && m.gpu_pct < 100 ? badge("▲", m.gpu_pct + " %", "var(--warn)") : document.createTextNode(m.gpu_pct === null ? "–" : m.gpu_pct + " %"));
    const ctx = el("td", {}, de(m.kontext) + (m.kontext_max ? " / " + de(m.kontext_max) : ""));
    tr.append(el("td",{class:"strong"}, m.name), el("td",{}, m.engine || "–"), el("td",{}, m.quant || "–"),
      el("td",{}, m.vram_gb + " GB"), gpu, ctx,
      el("td",{class:"dim"}, r ? `PID ${r.pid} · Port ${r.port || "–"} · ${r.cpu} % CPU` + (r.parallel ? ` · parallel ${r.parallel}` : "") : "–"),
      el("td",{}, fmtUntil(m.bis)));
    mb.append(tr);
  }
  for (const r of runners){  // Runner ohne passenden Eintrag in /api/ps
    const tr = el("tr");
    tr.append(el("td",{class:"strong"}, r.modell || "?"), el("td",{}, r.neue_engine ? "Ollama" : "–"), el("td",{},"–"), el("td",{},"–"), el("td",{},"–"),
      el("td",{}, r.kontext ? de(r.kontext) : "–"), el("td",{class:"dim"}, `PID ${r.pid} · Port ${r.port || "–"} · ${r.cpu} % CPU`), el("td",{},"–"));
    mb.append(tr);
  }
  if (!models.length && !(j.runner || []).length){
    const tr = el("tr"); tr.append(el("td",{colspan:"8", class:"dim"}, j.erreichbar
      ? "Gerade ist kein Modell im Speicher. Ollama lädt es bei der ersten Anfrage und entlädt es nach Keep-Alive wieder."
      : "Ollama antwortet nicht.")); mb.append(tr);
  }
  const mw = el("div",{class:"tablewrap"}); mw.append(mt); mc.append(mw); parts.push(mc);

  // Einstellungen + installierte Modelle nebeneinander
  const g = el("div",{class:"grid g2"});
  const sc = card("Einstellungen", j.quelle ? "gesetzte Werte hervorgehoben, sonst Standard" : "keine Einstellungen gefunden – es gelten die Standards");
  const list = el("div",{class:"kv"});
  const MAIN = ["OLLAMA_CONTEXT_LENGTH","OLLAMA_NUM_PARALLEL","OLLAMA_MAX_LOADED_MODELS","OLLAMA_KEEP_ALIVE",
                "OLLAMA_FLASH_ATTENTION","OLLAMA_KV_CACHE_TYPE","OLLAMA_HOST"];
  const rest = el("div",{class:"kv"});
  let restN = 0;
  for (const [key, [txt, dflt]] of Object.entries(desc)){
    const set = cfg[key] !== undefined && cfg[key] !== "";
    const auto = set && cfg[key] === "0" && ["OLLAMA_MAX_LOADED_MODELS","OLLAMA_NUM_PARALLEL","OLLAMA_CONTEXT_LENGTH"].includes(key);
    const row = el("div",{class:"kvrow" + (set ? " set" : "")});
    const left = el("div");
    left.append(el("div",{class:"kk"}, key.replace(/^OLLAMA_/, "")), el("div",{class:"kd"}, txt));
    row.append(left, el("div",{class:"kvv mono"}, set ? cfg[key] + (auto ? " (auto)" : "") : (dflt || "–")));
    if (MAIN.includes(key) || (set && !auto)) list.append(row); else { rest.append(row); restN++; }
  }
  sc.append(list);
  if (restN){
    const det = el("details"); det.append(el("summary",{class:"small strong"}, `Weitere Einstellungen mit Standardwert (${restN})`), rest);
    sc.append(det);
  }
  const others = Object.entries(cfg).filter(([k]) => !(k in desc));
  if (others.length){
    const det = el("details"); det.append(el("summary",{}, `Weitere Werte (${others.length})`));
    const pre = el("div",{class:"mono small pre"}); pre.textContent = others.map(([k,v]) => `${k}=${v}`).join("\n");
    det.append(pre); sc.append(det);
  }
  const ic = card(`Installiert (${(j.installiert || []).length})`, "wie „ollama list“");
  const it = el("table",{class:"otab"});
  const ih = el("tr"); for (const h of ["Modell","Größe","Quant.","geladen"]) ih.append(el("th",{},h));
  const ihead = el("thead"); ihead.append(ih); const ib = el("tbody"); it.append(ihead, ib);
  for (const m of (j.installiert || [])){
    const tr = el("tr"); const ld = el("td"); ld.append(m.geladen ? badge("●","ja","var(--good)") : document.createTextNode("–"));
    tr.append(el("td",{class:"strong", title:[m.familie, m.parameter, m.geaendert].filter(Boolean).join(" · ")}, m.name),
      el("td",{}, m.groesse_gb + " GB"), el("td",{}, m.quant || "–"), ld);
    ib.append(tr);
  }
  if (!(j.installiert || []).length){ const tr = el("tr"); tr.append(el("td",{colspan:"4", class:"dim"}, "–")); ib.append(tr); }
  const iw = el("div",{class:"tablewrap"}); iw.append(it); ic.append(iw);
  g.append(sc, ic);
  parts.push(g);
  return parts;
}

function coreHeatmap(host, cfg){
  const {times, cores, labels, types, sleeps} = cfg;
  const n = labels.length;
  const legend = binLegend(sleeps.length ? [legendEl([{name:"Ruhezustand", cls:"sl"}]).firstChild] : []);
  const W = Math.max(host.clientWidth || 500, 300);
  const rowH = n > 24 ? 7 : 11;
  const m = {l:40, r:12, t:6, b:24};
  const iw = W-m.l-m.r, ih = n*rowH, H = ih+m.t+m.b;
  const svg = sv("svg",{viewBox:`0 0 ${W} ${H}`, height:H, role:"img", "aria-label":"Auslastung je CPU-Kern"});
  const tip = el("div",{class:"tip"});
  host.replaceChildren(legend, svg, tip);
  const idx = []; for (let i=0;i<times.length;i++) if (cores[i]) idx.push(i);
  if (!n || !idx.length){
    const t = sv("text",{x:W/2,y:H/2,"text-anchor":"middle"}); t.textContent = "keine Kerndaten (ältere Sitzung oder nicht verfügbar)";
    svg.append(t); return;
  }
  const t0 = times[idx[0]], t1 = Math.max(times[idx[idx.length-1]], t0+1000);
  // Spalten = gleich lange Zeitabschnitte (Mittelwert je Kern); Abschnitte ohne Messung
  // (Schlaf, Watchdog aus) bleiben leer - so stimmt die Zeitachse
  const cols = Math.max(1, Math.min(idx.length, Math.floor(iw/3)));
  const cw = iw/cols, gap = cw >= 4 ? 1 : 0, span = (t1-t0)/cols;
  const buckets = Array.from({length:cols}, (_,c) => ({t:t0+c*span, te:t0+(c+1)*span, sums:new Array(n).fill(0), cnt:0}));
  for (const i of idx){
    const row = cores[i]; if (!row || row.length !== n) continue;
    const bk = buckets[Math.min(cols-1, Math.floor((times[i]-t0)/span))];
    bk.cnt++; for (let j=0;j<n;j++) bk.sums[j] += row[j];
  }
  for (const bk of buckets) bk.v = bk.cnt ? bk.sums.map(s => s/bk.cnt) : null;
  buckets.forEach((bk, c) => {
    if (!bk.v) return;
    for (let j=0;j<n;j++){
      const r = sv("rect",{x:m.l+c*cw, y:m.t+j*rowH, width:Math.max(cw-gap,0.6), height:rowH-1});
      r.style.fill = coreColor(bk.v[j]); svg.append(r);
    }
  });
  for (const [a,b] of sleeps){
    if (b < t0 || a > t1) continue;
    const xa = m.l + (Math.max(a,t0)-t0)/(t1-t0)*iw, xb = m.l + (Math.min(b,t1)-t0)/(t1-t0)*iw;
    svg.append(sv("rect",{x:xa,y:m.t,width:Math.max(xb-xa,2),height:ih,fill:"var(--sleep)"}));
  }
  // Kernbeschriftung (jede 2. Zeile bei vielen Kernen) + Trennlinie E/P
  for (let j=0;j<n;j++){
    if (n > 24 && j % 2) continue;
    const tx = sv("text",{x:m.l-6, y:m.t+j*rowH+rowH-2, "text-anchor":"end"});
    tx.textContent = labels[j]; tx.style.fontSize = n > 24 ? "9px" : "10px"; svg.append(tx);
    if (j>0 && types[j] !== types[j-1]){
      const ln = sv("line",{x1:m.l-34,x2:m.l+iw,y1:m.t+j*rowH-0.5,y2:m.t+j*rowH-0.5});
      ln.style.stroke = "var(--ink2)"; ln.style.strokeWidth = 1; svg.append(ln);
    }
  }
  const ticks = Math.min(6, Math.max(2, Math.floor(iw/110)));
  for (let i=0;i<=ticks;i++){
    const t = t0 + (t1-t0)*i/ticks;
    const tx = sv("text",{x:m.l+(t-t0)/(t1-t0)*iw, y:H-6, "text-anchor": i===0?"start":(i===ticks?"end":"middle")});
    tx.textContent = hhmm(t); svg.append(tx);
  }
  const hl = sv("rect",{visibility:"hidden", fill:"none"}); hl.style.stroke = "var(--ink)"; hl.style.strokeWidth = 1.5;
  svg.append(hl);
  const hit = sv("rect",{x:m.l,y:m.t,width:iw,height:ih,fill:"transparent"}); svg.append(hit);
  hit.addEventListener("pointermove", ev => {
    const r = svg.getBoundingClientRect(), sc = W / r.width;
    const c = Math.min(cols-1, Math.max(0, Math.floor(((ev.clientX-r.left)*sc - m.l)/cw)));
    const j = Math.min(n-1, Math.max(0, Math.floor(((ev.clientY-r.top)*sc - m.t)/rowH)));
    const bk = buckets[c];
    if (!bk.v){ tip.style.display = "none"; hl.setAttribute("visibility","hidden"); return; }
    hl.setAttribute("x", m.l+c*cw); hl.setAttribute("y", m.t+j*rowH); hl.setAttribute("width", Math.max(cw,2));
    hl.setAttribute("height", rowH-1); hl.setAttribute("visibility","visible");
    const act = bk.v.filter(v => v >= ACTIVE_AT).length;
    tip.replaceChildren(el("div",{class:"t"}, hhmmss(bk.t) + " – " + hhmmss(bk.te)));
    const row = el("div",{class:"r"}); const b = el("b",{class:"sq"}); b.style.background = coreColor(bk.v[j]);
    row.append(b, el("strong",{}, bk.v[j].toFixed(0) + " %"), el("span",{}, "Kern " + labels[j]));
    tip.append(row, el("div",{class:"r"}, `${act} von ${n} Kernen aktiv (ab 10 %)`));
    placeTip(tip, host, ev);
  });
  hit.addEventListener("pointerleave", () => { tip.style.display = "none"; hl.setAttribute("visibility","hidden"); });
}

/* ---------------------------------------------------------------- Daten */
function sleepsFrom(events){
  const out = [];
  for (const ln of events){
    const m = ln.match(/^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+!!! Mac hat ca\. ([\d.]+) min GESCHLAFEN/);
    if (m){ const end = parseTime(m[1]); out.push([end - (+m[2])*60000, end]); }
  }
  return out;
}
function jparse(s){ if (!s) return null; try { return JSON.parse(s); } catch(e){ return null; } }

// Sitzungsdaten im Speicher; neue Zeilen werden nur angehaengt
function initData(j){
  const D = {id:j.id, columns:j.columns, rows:[], tools:[], times:[], cores:[], temps:[], ollama:[],
             events:j.events.slice(), meta:j.meta || {}, offsets:j.offsets, total:j.total_rows,
             groups:[], ci:{}};
  j.columns.forEach((c,i) => D.ci[c] = i);
  state.data = D;
  appendRows(j.rows, j.tools, false);
  D.total = j.total_rows;
}
function appendRows(rows, tools, count=true){
  const D = state.data, ci = D.ci;
  rows.forEach((r, k) => {
    D.rows.push(r); D.tools.push(tools[k] || {});
    D.times.push(parseTime(r[ci.zeit]));
    D.cores.push(ci.kerne_json !== undefined ? jparse(r[ci.kerne_json]) : null);
    D.temps.push(ci.temp_json !== undefined ? jparse(r[ci.temp_json]) : null);
    D.ollama.push(ci.ollama_json !== undefined ? jparse(r[ci.ollama_json]) : null);
    for (const g of Object.keys(tools[k] || {})) if (!D.groups.includes(g)) D.groups.push(g);
    if (count) D.total++;
  });
  const order = state.ruleOrder;
  D.groups.sort((a,b) => { const ia = order.indexOf(a), ib = order.indexOf(b);
    return (ia<0?1e9:ia) - (ib<0?1e9:ib); });
  const MAX = 20000;   // Speicher im Browser begrenzen
  if (D.rows.length > MAX){ const cut = D.rows.length - MAX;
    for (const k of ["rows","tools","times","cores","temps","ollama"]) D[k].splice(0, cut); }
}
function rangeIdx(){
  const D = state.data, range = +$("#range").value;
  const idx = [];
  const last = D.times[D.times.length-1];
  for (let i=0;i<D.times.length;i++) if (!range || D.times[i] >= last - range*1000) idx.push(i);
  return idx;
}
const lastVal = name => { const D = state.data, i = D.ci[name]; return i === undefined || !D.rows.length ? "" : D.rows[D.rows.length-1][i]; };

/* ---------------------------------------------------------------- Bausteine */
const LV = {good:"var(--good)", warn:"var(--warn)", crit:"var(--crit)", info:"var(--s1)", neutral:"var(--ink2)"};
const LV_ICON = {good:"✓", warn:"▲", crit:"■", info:"i", neutral:"○"};
function kpi(label, value, sub, level){
  const t = el("div",{class:"kpi lv-" + (level || "neutral")});
  t.append(el("div",{class:"k"}, label));
  const v = el("div",{class:"v"});
  if (level && level !== "neutral"){ const i = el("i",{class:"ic"}, LV_ICON[level]); i.style.color = LV[level]; v.append(i); }
  v.append(document.createTextNode(value));
  t.append(v);
  if (sub) t.append(el("div",{class:"s", title:sub}, sub));
  return t;
}
function badge(icon, text, color){
  const b = el("span",{class:"badge"}); const i = el("i",{},icon); i.style.color = color;
  b.append(i, document.createTextNode(text)); return b;
}
function tile(k, v, s){ return kpi(k, v instanceof Node ? v.textContent : v, s); }
const fmtMB = mb => mb >= 1024 ? (mb/1024).toFixed(1) + " GB" : Math.round(mb) + " MB";
function card(title, sub, opts={}){
  const c = el(opts.tag || "div",{class:"card" + (opts.wide ? " wide" : "")});
  if (opts.tag === "details") c.append(el("summary",{}, title));
  else { const h = el("div",{class:"ch"}); h.append(el("h2",{}, title)); if (opts.action) h.append(opts.action); c.append(h); }
  if (sub) c.append(el("div",{class:"sub"}, sub));
  return c;
}
function gotoBtn(tab, text){
  const b = el("button",{class:"link"}, text + " →");
  b.addEventListener("click", () => showTab(tab)); return b;
}

/* ---------------------------------------------------------------- Kennzahlen */
function buildKpis(){
  const D = state.data, lastT = D.tools[D.tools.length-1] || {};
  const k = [];
  const awake = lastVal("wach_gehalten") === "1";
  k.push(kpi("Mac", awake ? "wach gehalten" : "normal", awake ? "caffeinate aktiv" : "kein Dienst mit „wach halten“ aktiv", awake ? "good" : "neutral"));
  const act = D.groups.filter(g => lastT[g] && lastT[g].n > 0);
  k.push(kpi("Dienste aktiv", String(act.length), act.join(", ") || "keine", act.length ? "info" : "neutral"));
  const lc = D.cores[D.cores.length-1], types = D.meta.kerntypen || [];
  if (lc){
    const aktiv = lc.filter(v => v >= ACTIVE_AT).length;
    const per = types.length === lc.length ? kindsOf(types).map(t => { const vs = lc.filter((_,i) => types[i] === t);
      return `${t} ${vs.filter(v => v >= ACTIVE_AT).length}/${vs.length}`; }).join(" · ") : "";
    k.push(kpi("CPU", (num(lastVal("cpu_pct")) ?? 0).toFixed(0) + " %", `${aktiv}/${lc.length} Kerne aktiv` + (per ? " · " + per : "")));
  }
  const lt = D.temps[D.temps.length-1], th = lastVal("thermik"), warnT = D.meta.temp_warn || 95;
  if (lt && lt.soc_max !== undefined){
    const lvl = lt.soc_max >= warnT ? "crit" : lt.soc_max >= warnT - 10 ? "warn" : "good";
    k.push(kpi("Temperatur", lt.soc_max.toFixed(0) + " °C", "Druck " + (th === "ok" ? "normal" : th || "–"), th && th !== "ok" && th !== "?" ? "warn" : lvl));
  }
  const used = num(lastVal("ram_used_mb")), tot = num(lastVal("ram_total_mb")), pr = lastVal("mem_pressure");
  const swap = num(lastVal("swap_mb"));
  k.push(kpi("RAM", used !== null ? (used/1024).toFixed(0) + (tot ? " / " + (tot/1024).toFixed(0) : "") + " GB" : "–",
    "Pressure " + (pr === "KRITISCH" ? "kritisch" : pr === "WARN" ? "Warnung" : pr || "–") + " · Swap " + (swap !== null ? fmtMB(swap) : "–"),
    pr === "KRITISCH" ? "crit" : pr === "WARN" || (swap || 0) > 1024 ? "warn" : pr === "normal" ? "good" : "neutral"));
  k.push(kpi("GPU", lastVal("gpu_pct") !== "" ? lastVal("gpu_pct") + " %" : "–",
    lastVal("gpu_mem_mb") !== "" ? fmtMB(+lastVal("gpu_mem_mb")) + " belegt" : ""));
  const sl = sleepsFrom(D.events);
  k.push(kpi("Ruhezustand", sl.length + "×", sl.length ? "zuletzt " + hhmm(sl[sl.length-1][1]) : "seit Start keiner", sl.length ? "crit" : "good"));
  state.view.kpis.replaceChildren(...k);
}

/* ---------------------------------------------------------------- Auffaelligkeiten */
function computeIssues(){
  const D = state.data, out = [];
  const sl = sleepsFrom(D.events);
  if (sl.length) out.push(["crit", `Der Mac hat ${sl.length}× geschlafen, zuletzt ${hhmm(sl[sl.length-1][1])} für ${Math.round((sl[sl.length-1][1]-sl[sl.length-1][0])/60000)} min. Grund im Ereignis-Log.`, "ev"]);
  const lt = D.temps[D.temps.length-1], warnT = D.meta.temp_warn || 95;
  if (lt && lt.soc_max >= warnT) out.push(["crit", `SoC-Temperatur ${lt.soc_max.toFixed(0)} °C (Warnschwelle ${warnT} °C).`, "hw"]);
  else if (lt && lt.soc_max >= warnT - 10) out.push(["warn", `SoC-Temperatur ${lt.soc_max.toFixed(0)} °C, nahe der Warnschwelle.`, "hw"]);
  const th = lastVal("thermik");
  if (th && th !== "ok" && th !== "?") out.push(["warn", `Thermischer Druck „${th}“: macOS drosselt die Leistung.`, "hw"]);
  const pr = lastVal("mem_pressure"), swap = num(lastVal("swap_mb"));
  if (pr === "KRITISCH") out.push(["crit", "Memory Pressure kritisch: der Speicher reicht nicht.", "hw"]);
  else if (pr === "WARN") out.push(["warn", "Memory Pressure erhöht.", "hw"]);
  if ((swap || 0) > 1024) out.push(["warn", `Swap belegt ${fmtMB(swap)}: der Mac lagert Speicher auf die SSD aus.`, "hw"]);
  if (lastVal("strom") === "Akku" && lastVal("wach_gehalten") === "1") out.push(["warn", "Akkubetrieb: wach halten wirkt nur eingeschränkt.", null]);
  if (lastVal("deckel_zu") === "1") out.push(["warn", "Deckel ist zu: ohne Netzteil und externen Monitor schläft der Mac.", null]);
  for (const inst of (state.ollama && state.ollama.instanzen) || []){
    for (const [lvl, txt] of inst.hinweise || []){
      if (lvl === "info") continue;
      out.push([lvl === "ernst" ? "crit" : "warn", (inst.haupt ? "" : `Ollama :${inst.url.split(":").pop()} – `) + txt, "ol"]);
    }
  }
  return out;
}
function buildIssues(){
  const host = state.view.issues, items = computeIssues();
  if (!items.length){
    host.replaceChildren(el("div",{class:"allok"}, "✓ Alles unauffällig"));
    return;
  }
  const rows = items.map(([lvl, txt, tab]) => {
    const r = el("div",{class:"issue lv-" + lvl});
    const i = el("i",{class:"ic"}, LV_ICON[lvl]); i.style.color = LV[lvl];
    r.append(i, el("span",{}, txt));
    if (tab) r.append(gotoBtn(tab, {ev:"Log", hw:"Hardware", ol:"Ollama"}[tab]));
    return r;
  });
  host.replaceChildren(...rows);
}

/* ---------------------------------------------------------------- Dienste */
function buildServices(){
  const D = state.data, idx = rangeIdx(), tbody = state.view.svcBody;
  const tot = num(lastVal("ram_total_mb"));
  const lastT = D.tools[D.tools.length-1] || {};
  const awakeRules = new Set((R.cfg ? R.cfg.regeln : []).filter(r => r.wach_halten).map(r => r.name));
  const rows = [];
  for (const g of D.groups){
    let cs = 0, cmax = 0, rmax = 0, cnt = 0;
    for (const i of idx){ const v = D.tools[i][g]; if (!v || !v.n) continue;
      cnt++; cs += +v.cpu; cmax = Math.max(cmax, +v.cpu); rmax = Math.max(rmax, +v.ram); }
    if (!cnt) continue;
    const now = lastT[g] || {n:0, cpu:0, ram:0};
    const tr = el("tr", now.n ? {} : {class:"ended"});
    const nm = el("td",{class:"nm"});
    const chip = el("span",{class:"chip"}); const b = el("b"); b.style.background = colorOf(g);
    chip.append(b, document.createTextNode(g)); nm.append(chip);
    if (awakeRules.has(g)) nm.append(el("span",{class:"tag", title:"hält den Mac wach"}, "wach"));
    const share = tot && now.ram ? now.ram / tot * 100 : null;
    const ram = el("td");
    const bar = el("span",{class:"bar"}); const fill = el("i"); fill.style.width = Math.min(100, share || 0) + "%";
    fill.style.background = colorOf(g); bar.append(fill);
    ram.append(bar, document.createTextNode(now.n ? fmtMB(+now.ram) + (share !== null ? ` (${share.toFixed(0)} %)` : "") : "–"));
    tr.append(nm, el("td",{}, now.n ? String(now.n) : "beendet"),
      el("td",{}, now.n ? (+now.cpu).toFixed(0) + " %" : "–"), el("td",{class:"dim"}, `Ø ${(cs/cnt).toFixed(0)} · max ${cmax.toFixed(0)} %`),
      ram, el("td",{class:"dim"}, "max " + fmtMB(rmax)),
      el("td",{class:"dim"}, now.n && now.rd !== undefined ? `${(+now.rd).toFixed(1)} / ${(+now.wr).toFixed(1)}` : "–"));
    rows.push(tr);
  }
  if (!rows.length){ const tr = el("tr"); tr.append(el("td",{colspan:"7", class:"nm dim"}, "Im gewählten Zeitraum lief kein Dienst.")); rows.push(tr); }
  tbody.replaceChildren(...rows);
}

/* ---------------------------------------------------------------- Ereignisse */
const EV_FILTERS = [["alle","Alle"], ["warn","Warnungen"], ["sleep","Ruhezustand"], ["svc","Dienste"], ["ol","Ollama"], ["sys","System"]];
state.evFilter = "alle"; state.evQuery = "";
function eventKind(ln){
  if (/!!!|GESCHLAFEN|pmset:/.test(ln)) return "sleep";
  if (/WARNUNG|Deckel ZU/.test(ln)) return "warn";
  if (/Ollama/.test(ln)) return "ol";
  if (/\s[+-] .+ (gestartet|beendet)|caffeinate|Regeln/.test(ln)) return "svc";
  return "sys";
}
function eventClass(ln){
  const k = eventKind(ln);
  return k === "sleep" ? "ev-sleep" : k === "warn" ? "ev-warn" : k === "svc" || k === "ol" ? "ev-start" : "ev-dim";
}
function evMatches(ln){
  const f = state.evFilter, q = state.evQuery.toLowerCase();
  if (q && !ln.toLowerCase().includes(q)) return false;
  if (f === "alle") return true;
  const k = eventKind(ln);
  if (f === "warn") return k === "warn" || k === "sleep" || /WARNUNG/.test(ln);
  return k === f;
}
function evRow(ln){
  const m = ln.match(/^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)\s+(.*)$/);
  const r = el("div",{class:"evrow " + eventClass(ln)});
  r.append(el("span",{class:"evt"}, m ? m[2] : ""), el("span",{class:"evm"}, m ? m[3] : ln));
  return r;
}
function renderEventList(){
  const V = state.view; if (!V) return;
  const lines = state.data.events.filter(evMatches).slice(-1000).reverse();
  V.evList.replaceChildren(...(lines.length ? lines.map(evRow) : [el("div",{class:"dim pad"}, "Keine passenden Ereignisse.")]));
  V.evCount.textContent = `${lines.length} von ${state.data.events.length}`;
}
function renderRecent(){
  const V = state.view; if (!V) return;
  const lines = state.data.events.filter(ln => eventKind(ln) !== "sys" || /gestartet/.test(ln)).slice(-8).reverse();
  V.recent.replaceChildren(...(lines.length ? lines.map(evRow) : [el("div",{class:"dim pad"}, "Noch keine Ereignisse.")]));
}
function prependEvents(lines){
  const V = state.view; if (!V) return;
  for (const ln of lines) if (evMatches(ln)) V.evList.prepend(evRow(ln));
  while (V.evList.childNodes.length > 1000) V.evList.lastChild.remove();
  V.evCount.textContent = `${V.evList.querySelectorAll(".evrow").length} von ${state.data.events.length}`;
  renderRecent();
}

function buildTable(){
  const det = state.view.details; if (!det || !det.open) return;
  const D = state.data, tb = state.view.tblBody;
  const hide = new Set(["tools_json","kerne_json","temp_json","ollama_json"]);
  const cols = D.columns.map((c,i) => [c,i]).filter(([c]) => !hide.has(c));
  if (!state.view.tblHead.childNodes.length){
    const hr = el("tr"); for (const [c] of cols) hr.append(el("th",{},c)); state.view.tblHead.append(hr);
  }
  const rows = [];
  for (const r of D.rows.slice(-50).reverse()){ const tr = el("tr"); for (const [,i] of cols) tr.append(el("td",{},r[i])); rows.push(tr); }
  tb.replaceChildren(...rows);
}

/* ---------------------------------------------------------------- Laeufe (Laufzeit-Protokoll) */
state.runs = null; state.runSvc = "alle"; state.runDays = "30"; state.runOpen = null;
const fmtDur = s => { s = Math.round(s || 0); if (s < 60) return s + " s"; if (s < 3600) return Math.floor(s/60) + " min";
  const h = Math.floor(s/3600), m = Math.floor(s%3600/60); return h < 48 ? `${h} h ${String(m).padStart(2,"0")} min` : `${Math.floor(h/24)} d ${h%24} h`; };
const fmtH = h => h >= 1 ? h.toFixed(1) + " h" : Math.round(h*60) + " min";

async function loadRuns(){
  if (document.hidden) return;
  try { const r = await fetch("/api/laeufe"); state.runs = await r.json(); renderRuns(); } catch(e) {}
}
function runsFiltered(){
  const all = (state.runs ? state.runs.laeufe : []).slice();
  const days = +state.runDays, since = days ? Date.now() - days*86400000 : 0;
  return all.filter(r => (state.runSvc === "alle" || r.dienst === state.runSvc) && parseTime(r.start) >= since);
}
function buildRunsTab(host){
  const ctl = el("div",{class:"runctl"});
  const svc = el("select",{"aria-label":"Dienst"}); svc.id = "runSvc";
  const days = el("select",{"aria-label":"Zeitraum"});
  for (const [v,t] of [["1","letzte 24 h"],["7","letzte 7 Tage"],["30","letzte 30 Tage"],["0","alles"]]){
    const o = el("option",{value:v}, t); if (v === state.runDays) o.selected = true; days.append(o); }
  svc.addEventListener("change", () => { state.runSvc = svc.value; renderRuns(); });
  days.addEventListener("change", () => { state.runDays = days.value; renderRuns(); });
  const dl = el("span",{class:"dl"});
  const a1 = el("a",{href:"/api/laeufe.csv", download:"laeufe.csv"}, "CSV herunterladen");
  const a2 = el("a",{href:"/api/laeufe.jsonl", download:"laeufe.jsonl"}, "JSONL herunterladen");
  dl.append(a1, document.createTextNode(" · "), a2);
  const l1 = el("label"); l1.append(document.createTextNode("Dienst "), svc);
  const l2 = el("label"); l2.append(document.createTextNode("Zeitraum "), days);
  ctl.append(l1, l2, dl);
  const V = state.rv = {};
  V.runOpen = card("Läuft gerade", null, {wide:true}); V.runOpenBody = el("div"); V.runOpen.append(V.runOpenBody);
  V.runSum = card("Zusammenfassung je Dienst", "abgeschlossene Läufe im gewählten Zeitraum", {wide:true}); V.runSumBody = el("div",{class:"tablewrap"}); V.runSum.append(V.runSumBody);
  V.runGantt = card("Wann lief was", "Jeder Balken ist ein Lauf. Darüberfahren für Details.", {wide:true}); V.runGanttBody = el("div",{class:"plot"}); V.runGantt.append(V.runGanttBody);
  V.runList = card("Alle Läufe", "neueste oben · Zeile anklicken für Details", {wide:true}); V.runListBody = el("div",{class:"tablewrap tall"}); V.runList.append(V.runListBody);
  V.runPath = el("div",{class:"sub mono"});
  host.replaceChildren(ctl, V.runOpen, V.runSum, V.runGantt, V.runList, V.runPath);
}
function renderRuns(){
  const V = state.rv; if (!V || !V.runSumBody || !state.runs) return;
  const all = state.runs.laeufe || [];
  // Dienst-Auswahl aktualisieren
  const sel = $("#runSvc");
  const names = [...new Set(all.map(r => r.dienst).concat((state.runs.offen || []).map(r => r.dienst)))].sort();
  const want = ["alle", ...names];
  if ([...sel.options].map(o => o.value).join() !== want.join()){
    sel.replaceChildren(...want.map(n => { const o = el("option",{value:n}, n === "alle" ? "alle Dienste" : n); if (n === state.runSvc) o.selected = true; return o; }));
  }
  V.runPath.textContent = "Datei: " + (state.runs.pfad || "") + " (wird über alle Sitzungen fortgeschrieben)";

  // laufend
  const offen = (state.runs.offen || []).filter(r => state.runSvc === "alle" || r.dienst === state.runSvc);
  V.runOpen.hidden = !offen.length;
  if (offen.length){
    const t = el("table"); const hr = el("tr");
    for (const h of ["Dienst","seit","Dauer","Status","CPU Ø / max","Kernstunden","RAM Ø / max","Disk lesen / schreiben"]) hr.append(el("th",{},h));
    const th = el("thead"); th.append(hr); const tb = el("tbody"); t.append(th, tb);
    for (const r of offen){
      const tr = el("tr");
      tr.append(svcChip(r.dienst), el("td",{}, r.start.slice(5,16)), el("td",{class:"strong"}, fmtDur(r.dauer_s)),
        el("td",{}, r.status === "laeuft" ? "läuft" : r.status), el("td",{}, `${r.cpu_avg_pct} / ${r.cpu_max_pct} %`),
        el("td",{}, fmtH(r.cpu_kernstunden)), el("td",{}, `${fmtMB(r.ram_avg_mb)} / ${fmtMB(r.ram_max_mb)}`),
        el("td",{}, `${fmtMB(r.disk_gelesen_mb)} / ${fmtMB(r.disk_geschrieben_mb)}`));
      tb.append(tr);
    }
    V.runOpenBody.replaceChildren(t);
  }

  const runs = runsFiltered();
  // Zusammenfassung je Dienst
  const by = {};
  for (const r of runs){ (by[r.dienst] = by[r.dienst] || []).push(r); }
  const st = el("table"); const sh = el("tr");
  for (const h of ["Dienst","Läufe","Laufzeit gesamt","Ø Dauer","längster","CPU Ø","Kernstunden","RAM max","Disk lesen / schreiben","Schlaf"]) sh.append(el("th",{},h));
  const sth = el("thead"); sth.append(sh); const stb = el("tbody"); st.append(sth, stb);
  for (const [name, rs] of Object.entries(by).sort((a,b) => b[1].length - a[1].length)){
    const tot = rs.reduce((a,r) => a + r.dauer_s, 0), longest = Math.max(...rs.map(r => r.dauer_s));
    const wcpu = tot ? rs.reduce((a,r) => a + r.cpu_avg_pct * r.dauer_s, 0) / tot : 0;
    const tr = el("tr");
    tr.append(svcChip(name), el("td",{}, String(rs.length)), el("td",{class:"strong"}, fmtDur(tot)), el("td",{}, fmtDur(tot/rs.length)),
      el("td",{}, fmtDur(longest)), el("td",{}, wcpu.toFixed(0) + " %"),
      el("td",{}, fmtH(rs.reduce((a,r) => a + (r.cpu_kernstunden || 0), 0))),
      el("td",{}, fmtMB(Math.max(...rs.map(r => r.ram_max_mb || 0)))),
      el("td",{}, `${fmtMB(rs.reduce((a,r) => a + (r.disk_gelesen_mb||0), 0))} / ${fmtMB(rs.reduce((a,r) => a + (r.disk_geschrieben_mb||0), 0))}`),
      el("td",{}, String(rs.reduce((a,r) => a + (r.schlafphasen||0), 0)) + "×"));
    stb.append(tr);
  }
  if (!runs.length){ const tr = el("tr"); tr.append(el("td",{colspan:"10", class:"dim"},
    all.length ? "Keine abgeschlossenen Läufe im gewählten Zeitraum." : "Noch keine abgeschlossenen Läufe. Sobald ein Dienst endet, erscheint er hier.")); stb.append(tr); }
  V.runSumBody.replaceChildren(st);

  runGantt(V.runGanttBody, runs.concat(offen));

  // Liste
  const lt = el("table",{class:"runs"}); const lh = el("tr");
  for (const h of ["Dienst","Start","Ende","Dauer","Status","CPU Ø / max","Kernstd.","RAM Ø / max","Disk R / W","SoC max","Schlaf","Ollama-Modelle"]) lh.append(el("th",{},h));
  const lth = el("thead"); lth.append(lh); const ltb = el("tbody"); lt.append(lth, ltb);
  runs.slice().reverse().slice(0, 500).forEach((r, k) => {
    const key = r.dienst + r.start + r.sitzung;
    const tr = el("tr",{class:"clickable" + (r.status !== "beendet" ? " note" : "")});
    tr.append(svcChip(r.dienst), el("td",{}, r.start.slice(5,16)), el("td",{}, r.ende.slice(11,16)),
      el("td",{class:"strong"}, fmtDur(r.dauer_s)), el("td",{class:"dim"}, r.status),
      el("td",{}, `${r.cpu_avg_pct} / ${r.cpu_max_pct} %`), el("td",{}, fmtH(r.cpu_kernstunden || 0)),
      el("td",{}, `${fmtMB(r.ram_avg_mb)} / ${fmtMB(r.ram_max_mb)}`),
      el("td",{}, `${fmtMB(r.disk_gelesen_mb||0)} / ${fmtMB(r.disk_geschrieben_mb||0)}`),
      el("td",{}, r.soc_temp_max ? Math.round(r.soc_temp_max) + " °C" : "–"),
      el("td",{}, r.schlafphasen ? `${r.schlafphasen}× (${r.geschlafen_min} min)` : "–"),
      el("td",{class:"dim"}, (r.ollama_modelle || []).join(", ") || "–"));
    ltb.append(tr);
    const det = el("tr",{class:"detail"}); det.hidden = state.runOpen !== key;
    const td = el("td",{colspan:"12"});
    const kv = [["Befehl", r.befehl || "–"], ["PIDs", (r.pids || []).join(", ") || "–"],
      ["beobachtet", fmtDur(r.beobachtet_s) + (r.vor_watchdog_gestartet ? " (Dienst lief schon vor dem Watchdog)" : "")],
      ["Prozesse max", String(r.prozesse_max)], ["RAM-RSS max", fmtMB(r.rss_max_mb || 0)],
      ["GPU Ø / max", r.gpu_avg_pct !== null && r.gpu_avg_pct !== undefined ? `${r.gpu_avg_pct} / ${r.gpu_max_pct} %` : "–"],
      ["Memory Pressure max", r.mem_pressure_max], ["Swap max", r.swap_max_mb !== null && r.swap_max_mb !== undefined ? fmtMB(r.swap_max_mb) : "–"],
      ["Thermik max", r.thermik_max], ["Sitzung", r.sitzung], ["Rechner", r.rechner || "–"], ["Version", r.watchdog_version]];
    const g = el("div",{class:"rundet"});
    for (const [k2, v] of kv){ g.append(el("div",{class:"dim"}, k2), el("div",{class: k2 === "Befehl" ? "mono" : ""}, v)); }
    td.append(g); det.append(td); ltb.append(det);
    tr.addEventListener("click", () => { state.runOpen = state.runOpen === key ? null : key; det.hidden = state.runOpen !== key; });
  });
  if (!runs.length){ const tr = el("tr"); tr.append(el("td",{colspan:"12", class:"dim"}, "–")); ltb.append(tr); }
  V.runListBody.replaceChildren(lt);
}
function svcChip(name){
  const td = el("td"); const c = el("span",{class:"chip"}); const b = el("b"); b.style.background = colorOf(name);
  c.append(b, document.createTextNode(name)); td.append(c); return td;
}
/* Zeitleiste: eine Zeile je Dienst, ein Balken je Lauf */
function runGantt(host, runs){
  const names = [...new Set(runs.map(r => r.dienst))].sort((a,b) => state.ruleOrder.indexOf(a) - state.ruleOrder.indexOf(b));
  const W = Math.max(host.clientWidth || 800, 320), rowH = 26, m = {l:110, r:14, t:6, b:24};
  const H = m.t + m.b + Math.max(1, names.length) * rowH;
  const svg = sv("svg",{viewBox:`0 0 ${W} ${H}`, height:H, role:"img", "aria-label":"Zeitleiste der Läufe"});
  const tip = el("div",{class:"tip"});
  host.replaceChildren(svg, tip);
  if (!runs.length){ const t = sv("text",{x:W/2,y:H/2,"text-anchor":"middle"}); t.textContent = "keine Läufe"; svg.append(t); return; }
  const now = Date.now();
  let t0 = Math.min(...runs.map(r => parseTime(r.start))), t1 = Math.max(...runs.map(r => parseTime(r.ende)), t0 + 60000);
  if (+state.runDays) t0 = Math.max(t0, now - (+state.runDays)*86400000);
  const iw = W - m.l - m.r, x = t => m.l + (t - t0)/(t1 - t0)*iw;
  names.forEach((n, i) => {
    const yy = m.t + i*rowH;
    if (i % 2 === 0){ const bg = sv("rect",{x:m.l, y:yy, width:iw, height:rowH}); bg.style.fill = "var(--soft)"; svg.append(bg); }
    const tx = sv("text",{x:m.l-8, y:yy+rowH/2+4, "text-anchor":"end"}); tx.textContent = n.length > 15 ? n.slice(0,14)+"…" : n; tx.style.fill = "var(--ink)"; svg.append(tx);
  });
  const span = t1 - t0, fmtT = t => span > 2*86400000 ? new Date(t).toLocaleDateString("de-DE",{day:"2-digit",month:"2-digit"}) + " " + hhmm(t) : hhmm(t);
  for (let i=0;i<=5;i++){
    const t = t0 + span*i/5, xx = x(t);
    const ln = sv("line",{x1:xx,x2:xx,y1:m.t,y2:H-m.b}); ln.style.stroke = "var(--grid)"; svg.append(ln);
    const tx = sv("text",{x:xx, y:H-6, "text-anchor": i===0?"start":i===5?"end":"middle"}); tx.textContent = fmtT(t); svg.append(tx);
  }
  for (const r of runs){
    const i = names.indexOf(r.dienst), a = Math.max(parseTime(r.start), t0), b = parseTime(r.ende);
    if (b < t0) continue;
    const rect = sv("rect",{x:x(a), y:m.t + i*rowH + 5, width:Math.max(3, x(b) - x(a)), height:rowH-10, rx:3});
    rect.style.fill = colorOf(r.dienst);
    if (r.status !== "beendet") rect.style.opacity = r.status === "laeuft" ? 0.6 : 0.85;
    rect.addEventListener("pointermove", ev => {
      tip.replaceChildren(el("div",{class:"t"}, `${r.dienst} · ${r.start.slice(5,16)} – ${r.ende.slice(11,16)}`));
      for (const line of [`Dauer ${fmtDur(r.dauer_s)} (${r.status === "laeuft" ? "läuft" : r.status})`,
                          `CPU Ø ${r.cpu_avg_pct} %, max ${r.cpu_max_pct} % · ${fmtH(r.cpu_kernstunden||0)} Kernzeit`,
                          `RAM Ø ${fmtMB(r.ram_avg_mb)}, max ${fmtMB(r.ram_max_mb)}`]) tip.append(el("div",{class:"r"}, el("span",{}, line)));
      placeTip(tip, host, ev);
    });
    rect.addEventListener("pointerleave", () => { tip.style.display = "none"; });
    svg.append(rect);
  }
}
setInterval(() => { if (state.tab === "lf") loadRuns(); }, 15000);

/* ---------------------------------------------------------------- Diagnose-Log */
state.logMode = "ev"; state.diagLevel = "debug"; state.diagQuery = ""; state.diagOff = -1; state.diagFor = null; state.diagLines = [];
const DIAG_RANK = {DEBUG:0, INFO:1, WARN:2};
function diagMatches(ln){
  const lv = (ln.match(/^\S+ \S+ (DEBUG|INFO|WARN)/) || [])[1] || "INFO";
  if (DIAG_RANK[lv] < ({debug:0, info:1, warn:2})[state.diagLevel]) return false;
  return !state.diagQuery || ln.toLowerCase().includes(state.diagQuery.toLowerCase());
}
function diagRow(ln){
  const m = ln.match(/^(\S+) (\S+) (DEBUG|INFO|WARN)\s+(.*)$/);
  const r = el("div",{class:"evrow lv-" + (m ? m[3].toLowerCase() : "info")});
  r.append(el("span",{class:"evt"}, m ? m[2] : ""), el("span",{class:"lvl"}, m ? m[3] : ""), el("span",{class:"evm"}, m ? m[4] : ln));
  return r;
}
async function loadDiag(){
  const V = state.view; if (!V || !state.data || document.hidden) return;
  if (state.diagFor !== state.data.id){ state.diagFor = state.data.id; state.diagOff = -1; state.diagLines = []; V.diagList.replaceChildren(); }
  try {
    const r = await fetch(`/api/diag?s=${encodeURIComponent(state.data.id)}&off=${state.diagOff}`);
    const j = await r.json();
    if (!j.vorhanden){ V.diagList.replaceChildren(el("div",{class:"dim pad"}, "Für diese Sitzung gibt es kein Diagnose-Log (Sitzung vor Version 1.7 oder nur --serve).")); return; }
    state.diagOff = j.off;
    if (!j.lines.length) return;
    state.diagLines.push(...j.lines);
    if (state.diagLines.length > 8000) state.diagLines.splice(0, state.diagLines.length - 8000);
    const atTop = V.diagList.scrollTop < 20;
    for (const ln of j.lines) if (diagMatches(ln)) V.diagList.prepend(diagRow(ln));
    while (V.diagList.childNodes.length > 3000) V.diagList.lastChild.remove();
    if (atTop) V.diagList.scrollTop = 0;
    V.diagCount.textContent = `${state.diagLines.length} Zeilen geladen`;
  } catch(e) {}
}
function renderDiag(){
  const V = state.view; if (!V) return;
  const rows = state.diagLines.filter(diagMatches).slice(-3000).reverse().map(diagRow);
  V.diagList.replaceChildren(...(rows.length ? rows : [el("div",{class:"dim pad"}, "Keine passenden Zeilen.")]));
}
setInterval(() => { if (state.tab === "ev" && state.logMode === "diag") loadDiag(); }, 3000);

/* ---------------------------------------------------------------- Aufbau */
function buildOverview(){
  const D = state.data;
  const tabs = {ov:$("#tab-ov"), hw:$("#tab-hw"), ol:$("#tab-ol"), lf:$("#tab-lf"), ev:$("#tab-ev")};
  if (!D || !D.rows.length){
    state.view = null;
    buildRunsTab(tabs.lf);
    if (state.runs) renderRuns();
    const msg = state.sessions.length ? "Diese Sitzung hat noch keine Messwerte – sie erscheinen automatisch."
      : "Noch keine Logs gefunden. Starte scan_watchdog.py, dann erscheinen hier die Daten.";
    for (const [k, t] of Object.entries(tabs)) if (k !== "lf") t.replaceChildren(el("div",{class:"empty"}, msg));
    return;
  }
  const V = state.view = {panels:[]};
  const add = (tab, cardEl, build) => { const p = new Panel(cardEl, build); p.tab = tab; V.panels.push(p); return p; };
  const view = () => { const idx = rangeIdx(); return {idx, T: idx.map(i => D.times[i]), sleeps: sleepsFrom(D.events)}; };
  const pickTools = (idx, g, k) => idx.map(i => D.tools[i][g] ? +D.tools[i][g][k] : 0);
  const shown = () => D.groups.filter(g => rangeIdx().some(i => D.tools[i][g] && D.tools[i][g].n > 0));
  const grid = cls => el("div",{class:"grid " + (cls || "")});

  // ======== Uebersicht
  V.kpis = el("div",{class:"kpis"});
  const g1 = grid("g2");
  const iss = card("Auffälligkeiten", "Was gerade Aufmerksamkeit braucht");
  V.issues = el("div",{class:"issues"}); iss.append(V.issues);
  const rec = card("Letzte Ereignisse", null, {action: gotoBtn("ev", "alle")});
  V.recent = el("div",{class:"evlist short"}); rec.append(V.recent);
  g1.append(iss, rec);
  const svc = card("Dienste", D.meta.rusage === false ? "RAM = Resident Set Size" : "RAM = Speicher-Footprint wie in der Aktivitätsanzeige · Disk in MB/s (lesen / schreiben)", {wide:true});
  const st = el("table",{class:"svc"}); const hr = el("tr");
  for (const h of ["Dienst","Prozesse","CPU","CPU im Zeitraum","RAM","RAM im Zeitraum","Disk"]) hr.append(el("th",{},h));
  const th = el("thead"); th.append(hr); V.svcBody = el("tbody"); st.append(th, V.svcBody);
  const sw = el("div",{class:"tablewrap"}); sw.append(st); svc.append(sw);
  const g2 = grid("g2");
  const cCpu = card("CPU je Dienst", "100 % = ein Kern voll ausgelastet"); g2.append(cCpu);
  const cRam = card("RAM je Dienst", null); g2.append(cRam);
  add("ov", cCpu, host => { const {idx, T, sleeps} = view();
    lineChart(host, {title:"CPU je Dienst", unit:"%", digits:0, times:T, sleeps,
      series: shown().map(g => ({name:g, color:colorOf(g), values:pickTools(idx, g, "cpu")}))}); });
  add("ov", cRam, host => { const {idx, T, sleeps} = view();
    lineChart(host, {title:"RAM je Dienst", unit:" GB", digits:2, times:T, sleeps,
      series: shown().map(g => ({name:g, color:colorOf(g), values:pickTools(idx, g, "ram").map(v => v/1024)}))}); });
  tabs.ov.replaceChildren(V.kpis, g1, svc, g2);

  // ======== Hardware
  const labels = D.meta.kerne || [], types = D.meta.kerntypen || [];
  const kinds = kindsOf(types);
  const coreSub = labels.length
    ? `${labels.length} logische Kerne` + (kinds.length > 1 ? " · " + kinds.map(k => `${KIND_NAME[k]||k}: ${types.filter(t => t===k).length}`).join(", ") : "")
      + (D.meta.chip ? " · " + D.meta.chip : "")
    : "Auslastung je logischem Kern";
  const seg = el("div",{class:"seg", role:"group", "aria-label":"Ansicht"});
  const barCard = card("Kerne", coreSub, {wide:true, action: seg});
  for (const [k, t] of [["now","jetzt"],["avg","Ø Zeitraum"],["max","Maximum"]]){
    const b = el("button",{"data-m":k}, t); if (k === state.coreMode) b.classList.add("on");
    b.addEventListener("click", () => { state.coreMode = k; seg.querySelectorAll("button").forEach(x => x.classList.toggle("on", x.dataset.m === k)); barPanel.draw(true); });
    seg.append(b);
  }
  const coreRows = idx => idx.map(i => D.cores[i]).filter(r => r && r.length === labels.length);
  const barPanel = add("hw", barCard, host => {
    const rows = coreRows(rangeIdx());
    let loads = null, mode = "jetzt";
    if (rows.length){
      if (state.coreMode === "now") loads = rows[rows.length-1];
      else if (state.coreMode === "avg"){ loads = labels.map((_,j) => rows.reduce((a,r) => a + r[j], 0)/rows.length); mode = "Ø im Zeitraum"; }
      else { loads = labels.map((_,j) => Math.max(...rows.map(r => r[j]))); mode = "Maximum im Zeitraum"; }
    }
    coreBars(host, {loads, labels, types, mode});
  });
  const perKind = () => kinds.map(k => ({name: KIND_NAME[k] || k, color: KIND_COLOR[k] || "var(--s1)",
    ix: types.map((t,i) => t === k ? i : -1).filter(i => i >= 0)}));
  const gh = grid("g2");
  const cAct = card("Aktive Kerne", "Kerne mit mindestens 10 % Last"); const cTyp = card("Last je Kerntyp", "Durchschnitt aller Kerne eines Typs");
  const cTmp = card("Temperatur", "SoC = höchster Die-Sensor, Ø = Mittel der Die-Sensoren");
  const cGpu = card("GPU", "Auslastung der Apple-Silicon-GPU");
  const cMem = card("Speicher", "System-RAM, GPU-Speicher, Swap, Ollama-Modelle", {wide:true});
  gh.append(cAct, cTyp, cTmp, cGpu, cMem);
  add("hw", cAct, host => { const {idx, T, sleeps} = view();
    const maxN = Math.max(1, ...kinds.map(k => types.filter(t => t === k).length));
    lineChart(host, {title:"Aktive Kerne", unit:"", digits:0, yMax:maxN, integer:true, times:T, sleeps, empty:"keine Kerndaten",
      series: perKind().map(s => ({name:s.name, color:s.color, values: idx.map(i => { const r = D.cores[i];
        return r && r.length === labels.length ? s.ix.filter(j => r[j] >= ACTIVE_AT).length : null; })}))}); });
  add("hw", cTyp, host => { const {idx, T, sleeps} = view();
    lineChart(host, {title:"Last je Kerntyp", unit:"%", digits:0, yMax:100, times:T, sleeps, empty:"keine Kerndaten",
      series: perKind().map(s => ({name:s.name, color:s.color, values: idx.map(i => { const r = D.cores[i];
        return r && r.length === labels.length ? s.ix.reduce((a,j) => a + r[j], 0)/s.ix.length : null; })}))}); });
  add("hw", cTmp, host => { const {idx, T, sleeps} = view();
    const tv = k => idx.map(i => D.temps[i] && D.temps[i][k] !== undefined ? +D.temps[i][k] : null);
    const ser = [{name:"SoC max", color:"var(--s2)", values:tv("soc_max")}, {name:"SoC Ø", color:"var(--s1)", values:tv("soc_avg")},
                 {name:"Batterie", color:"var(--s3)", values:tv("batterie")}, {name:"SSD", color:"var(--s4)", values:tv("ssd")}]
                 .filter(s => s.values.some(v => v !== null));
    lineChart(host, {title:"Temperatur", unit:" °C", digits:0, times:T, sleeps, series:ser,
      refLine: ser.length ? {value: D.meta.temp_warn || 95, label:"Warnschwelle " + (D.meta.temp_warn || 95) + " °C"} : null,
      empty:"keine Temperaturdaten"}); });
  add("hw", cGpu, host => { const {idx, T, sleeps} = view(), i = D.ci.gpu_pct;
    lineChart(host, {title:"GPU", unit:"%", digits:0, yMax:100, times:T, sleeps, empty:"keine GPU-Daten",
      series:[{name:"GPU", color:"var(--s1)", values: idx.map(k => i === undefined ? null : num(D.rows[k][i]))}]}); });
  const ov = k => idx => idx.map(i => D.ollama[i] && D.ollama[i][k] !== undefined && D.ollama[i][k] !== null ? +D.ollama[i][k] : null);
  add("hw", cMem, host => { const {idx, T, sleeps} = view();
    const c = name => idx.map(k => { const i = D.ci[name]; const v = i === undefined ? null : num(D.rows[k][i]); return v === null ? null : v/1024; });
    const tot = num(lastVal("ram_total_mb"));
    lineChart(host, {title:"Speicher", unit:" GB", digits:1, yMax: tot ? tot/1024 : 0, times:T, sleeps, series:[
      {name:"System-RAM", color:"var(--s1)", values:c("ram_used_mb")}, {name:"GPU-Speicher", color:"var(--s2)", values:c("gpu_mem_mb")},
      {name:"Swap", color:"var(--s3)", values:c("swap_mb")}, {name:"Ollama-Modelle", color:"var(--s4)", values:ov("vram_gb")(idx)}]
      .filter(s => s.values.some(v => v !== null))}); });
  const heat = card("Verlauf je Kern (Heatmap)", "Jede Zeile ein Kern, Zeit nach rechts. Farbe = Laststufe, grau = inaktiv.", {tag:"details", wide:true});
  const heatPanel = add("hw", heat, host => { if (!heat.open) return; const {idx, T, sleeps} = view();
    coreHeatmap(host, {times:T, cores:idx.map(i => D.cores[i]), labels, types, sleeps}); });
  heat.addEventListener("toggle", () => heatPanel.draw(true));
  tabs.hw.replaceChildren(barCard, gh, heat);

  // ======== Ollama
  V.ollamaBody = el("div");
  const go = grid("g2");
  const cRt = card("Antwortzeit", "Modell-Anfragen (chat, generate, embed) der Haupt-Instanz je Messintervall");
  const cRq = card("Anfragen", "abgeschlossene Anfragen je Messintervall");
  go.append(cRt, cRq);
  add("ol", cRt, host => { const {idx, T, sleeps} = view();
    lineChart(host, {title:"Antwortzeit", unit:" s", digits:1, times:T, sleeps, empty:"keine Anfragen im Ollama-Log",
      series:[{name:"Ø", color:"var(--s1)", values:ov("dauer_s")(idx)}, {name:"längste", color:"var(--s2)", values:ov("dauer_max_s")(idx)}]}); });
  add("ol", cRq, host => { const {idx, T, sleeps} = view();
    lineChart(host, {title:"Anfragen", unit:"", digits:0, integer:true, times:T, sleeps, empty:"keine Ollama-Daten",
      series:[{name:"Anfragen", color:"var(--s1)", values:ov("req")(idx)}, {name:"Fehler", color:"var(--s8)", values:ov("fehler")(idx)}]}); });
  tabs.ol.replaceChildren(V.ollamaBody, el("h2",{class:"section-h"},"Verlauf"), go);
  renderOllama();

  // ======== Laeufe
  buildRunsTab(tabs.lf);
  if (state.runs) renderRuns();

  // ======== Log: Ereignisse | Diagnose
  const mseg = el("div",{class:"seg"});
  const evc = card("Log", null, {wide:true, action: mseg});
  const evPane = el("div"), dgPane = el("div");
  for (const [k, t] of [["ev","Ereignisse"],["diag","Diagnose-Log"]]){
    const b = el("button",{"data-m":k}, t); if (k === state.logMode) b.classList.add("on");
    b.addEventListener("click", () => { state.logMode = k; mseg.querySelectorAll("button").forEach(x => x.classList.toggle("on", x.dataset.m === k));
      evPane.hidden = k !== "ev"; dgPane.hidden = k !== "diag"; if (k === "diag") loadDiag(); });
    mseg.append(b);
  }
  const fl = el("div",{class:"evtools"});
  const chips = el("div",{class:"seg"});
  for (const [k, t] of EV_FILTERS){
    const b = el("button",{"data-f":k}, t); if (k === state.evFilter) b.classList.add("on");
    b.addEventListener("click", () => { state.evFilter = k; chips.querySelectorAll("button").forEach(x => x.classList.toggle("on", x.dataset.f === k)); renderEventList(); });
    chips.append(b);
  }
  const q = el("input",{type:"search", placeholder:"Ereignisse durchsuchen …", "aria-label":"Ereignisse durchsuchen"}); q.value = state.evQuery;
  q.addEventListener("input", () => { state.evQuery = q.value; renderEventList(); });
  V.evCount = el("span",{class:"dim small"});
  fl.append(chips, q, V.evCount);
  V.evList = el("div",{class:"evlist long"});
  evPane.append(fl, V.evList);
  // Diagnose-Log
  const dfl = el("div",{class:"evtools"});
  const lchips = el("div",{class:"seg"});
  for (const [k, t] of [["debug","alles (Debug)"],["info","Info + Warnungen"],["warn","nur Warnungen"]]){
    const b = el("button",{"data-l":k}, t); if (k === state.diagLevel) b.classList.add("on");
    b.addEventListener("click", () => { state.diagLevel = k; lchips.querySelectorAll("button").forEach(x => x.classList.toggle("on", x.dataset.l === k)); renderDiag(); });
    lchips.append(b);
  }
  const dq = el("input",{type:"search", placeholder:"Diagnose-Log durchsuchen …", "aria-label":"Diagnose-Log durchsuchen"}); dq.value = state.diagQuery;
  dq.addEventListener("input", () => { state.diagQuery = dq.value; renderDiag(); });
  V.diagCount = el("span",{class:"dim small"});
  dfl.append(lchips, dq, V.diagCount);
  V.diagList = el("div",{class:"evlist long diag"});
  dgPane.append(el("div",{class:"sub"}, "Ausführliches Protokoll dieser Sitzung (diagnose-<sitzung>.log): Regelzuordnungen, Ollama-Suche, Dauer jeder Messung, Fehler von Hilfsprogrammen. Aktualisiert sich alle 3 s."), dfl, V.diagList);
  evPane.hidden = state.logMode !== "ev"; dgPane.hidden = state.logMode !== "diag";
  state.diagFor = null;
  evc.append(evPane, dgPane);
  V.details = el("details",{class:"card wide"});
  V.details.append(el("summary",{},"Messwerte (letzte 50)"));
  const wrap = el("div",{class:"tablewrap"}); const tbl = el("table");
  V.tblHead = el("thead"); V.tblBody = el("tbody"); tbl.append(V.tblHead, V.tblBody); wrap.append(tbl); V.details.append(wrap);
  V.details.addEventListener("toggle", buildTable);
  tabs.ev.replaceChildren(evc, V.details);
  renderEventList(); renderRecent();

  ollamaKey = ""; loadOllama();
  refreshOverview(true);
}

// Nur Inhalte aktualisieren - Seite, Reiter und Scrollposition bleiben, wie sie sind
function refreshOverview(force){
  if (!state.view || state.tab === "rules") return;
  if (document.hidden && !force){ state.dirty = true; return; }
  state.dirty = false;
  if (state.tab === "ov"){ buildKpis(); buildIssues(); buildServices(); }
  if (state.tab === "ev") buildTable();
  for (const p of state.view.panels){
    if (p.tab === state.tab) { p.stale = false; p.draw(force); } else p.stale = true;
  }
  updateLive();
}
let rafPending = false;
function scheduleRefresh(){
  if (rafPending) return; rafPending = true;
  requestAnimationFrame(() => { rafPending = false; refreshOverview(false); });
}

/* ---------------------------------------------------------------- Regeln */
const R = {cfg:null, saved:"", path:"", defaults:null, fileError:null, procs:[], errors:[],
           note:null, filter:"", onlyFree:false, timer:null, busy:false};
const HDR = {"Content-Type":"application/json", "X-Watchdog":"1"};
const lines = t => t.split(/\n/).map(x => x.trim()).filter(Boolean);

async function loadRules(){
  const r = await fetch("/api/rules"); const j = await r.json();
  R.cfg = j.config; R.saved = JSON.stringify(j.config); R.path = j.path;
  R.defaults = j.defaults; R.fileError = j.error;
  state.ruleOrder = j.config.regeln.map(x => x.name);
}
const isDirty = () => R.cfg && JSON.stringify(R.cfg) !== R.saved;
function changed(structural){
  if (structural) renderRules(); else updateBar();
  clearTimeout(R.timer); R.timer = setTimeout(testRules, 350);
}
async function testRules(){
  R.busy = true;
  try {
    const r = await fetch("/api/rules/test", {method:"POST", headers:HDR, body:JSON.stringify(R.cfg)});
    const j = await r.json();
    R.errors = j.errors || [];
    if (j.processes) R.procs = j.processes;
  } catch(e) { R.errors = ["Server nicht erreichbar"]; }
  R.busy = false;
  updateBar(); updateHits(); renderProcs();
}
async function saveRules(){
  const r = await fetch("/api/rules", {method:"POST", headers:HDR, body:JSON.stringify(R.cfg)});
  const j = await r.json();
  if (j.ok){
    R.cfg = j.config; R.saved = JSON.stringify(j.config); R.errors = []; R.fileError = null;
    state.ruleOrder = j.config.regeln.map(x => x.name);
    R.note = {cls:"ok", text:"Gespeichert – ein laufender Watchdog übernimmt die Regeln sofort."};
  } else { R.errors = j.errors || ["Speichern fehlgeschlagen"]; R.note = null; }
  renderRules(); testRules();
}
async function resetRules(){
  if (!confirm("Alle Regeln auf die Standardregeln aus dem Code zurücksetzen und speichern?")) return;
  const r = await fetch("/api/rules/reset", {method:"POST", headers:HDR, body:"{}"});
  const j = await r.json();
  R.cfg = j.config; R.saved = JSON.stringify(j.config); state.ruleOrder = j.config.regeln.map(x => x.name);
  R.note = {cls:"ok", text:"Standardregeln wiederhergestellt."};
  renderRules(); testRules();
}
function discard(){ R.cfg = JSON.parse(R.saved); R.note = null; renderRules(); testRules(); }

function uniqueName(base){
  let n = base || "Neue Regel", i = 2;
  const taken = new Set(R.cfg.regeln.map(r => r.name.toLowerCase()));
  while (taken.has(n.toLowerCase())) n = `${base} ${i++}`;
  return n;
}
function addRule(rule, focus=true){
  R.cfg.regeln.push(rule);
  R.note = null; changed(true);
  if (focus){
    const cards = document.querySelectorAll(".rule");
    const c = cards[cards.length-1];
    c.scrollIntoView({behavior:"smooth", block:"center"});
    c.querySelector("input[type=text]").focus();
  }
}
function ruleFromProc(p){
  const base = p.name.replace(/\.(py|sh|js|mjs|ts|jar|rb|pl|ps1)$/i, "");
  addRule({name: uniqueName(base), muster:[p.name.toLowerCase()], ausschluss:[],
           wach_halten:true, aktiv:true});
}

function updateBar(){
  const msg = $("#rulemsg"); if (!msg) return;
  msg.replaceChildren();
  const errs = R.errors.length ? R.errors : [];
  if (R.fileError) msg.append(el("div",{class:"err"}, "rules.json fehlerhaft, letzte gültige Regeln aktiv: " + R.fileError));
  for (const e of errs) msg.append(el("div",{class:"err"}, "✕ " + e));
  if (isDirty()) msg.append(el("div",{class:"dirty"}, "● Ungespeicherte Änderungen – Treffer unten zeigen bereits die neue Wirkung"));
  else if (R.note) msg.append(el("div",{class:R.note.cls}, "✓ " + R.note.text));
  else if (!errs.length) msg.append(el("div",{}, "Regeln aktiv · gespeichert in " + R.path));
  $("#btnSave").disabled = !isDirty() || errs.length > 0;
  $("#btnDiscard").disabled = !isDirty();
}
function updateHits(){
  document.querySelectorAll(".rule").forEach((card, i) => {
    const r = R.cfg.regeln[i]; if (!r) return;
    const ps = R.procs.filter(p => p.regel === r.name);
    const hits = card.querySelector(".hits"); hits.replaceChildren();
    if (!r.aktiv){ hits.textContent = "deaktiviert"; return; }
    const cpu = ps.reduce((a,p) => a+p.cpu, 0), ram = ps.reduce((a,p) => a+p.ram, 0);
    hits.append(el("strong",{}, ps.length + (ps.length === 1 ? " Prozess" : " Prozesse")),
      document.createTextNode(ps.length ? ` · ${cpu.toFixed(0)} % CPU · ${(ram/1024).toFixed(1)} GB` : " laufen gerade"));
  });
}

// Im Editor: Farbe nach Position in den (ggf. ungespeicherten) Regeln
function ruleColor(name){
  const i = R.cfg ? R.cfg.regeln.findIndex(r => r.name === name) : -1;
  return i < 0 ? colorOf(name) : `var(--s${(i % SLOTS) + 1})`;
}
function ruleCard(r, i){
  const card = el("div",{class:"rule" + (r.aktiv ? "" : " off")});
  card.style.setProperty("--c", ruleColor(r.name));
  const top = el("div",{class:"top"});
  const name = el("input",{type:"text", value:r.name, maxlength:"40", "aria-label":"Name der Regel"});
  name.addEventListener("input", () => { r.name = name.value; changed(false); });
  name.addEventListener("change", () => { card.style.setProperty("--c", ruleColor(r.name)); });
  const cb = (label, key, title) => {
    const l = el("label",{title}); const c = el("input",{type:"checkbox"}); c.checked = !!r[key];
    c.addEventListener("change", () => { r[key] = c.checked; card.classList.toggle("off", !r.aktiv); changed(false); updateHits(); });
    l.append(c, document.createTextNode(label)); return l;
  };
  const acts = el("div",{class:"acts"});
  const btn = (t, title, fn, dis) => { const b = el("button",{class:"icon ghost", title, "aria-label":title}, t);
    if (dis) b.disabled = true; b.addEventListener("click", fn); return b; };
  acts.append(
    btn("↑","nach oben (höhere Priorität)", () => { [R.cfg.regeln[i-1], R.cfg.regeln[i]] = [R.cfg.regeln[i], R.cfg.regeln[i-1]]; changed(true); }, i === 0),
    btn("↓","nach unten", () => { [R.cfg.regeln[i+1], R.cfg.regeln[i]] = [R.cfg.regeln[i], R.cfg.regeln[i+1]]; changed(true); }, i === R.cfg.regeln.length-1),
    btn("✕","Regel löschen", () => { if (confirm(`Regel „${r.name}“ löschen?`)){ R.cfg.regeln.splice(i,1); changed(true); } }));
  top.append(name, cb("aktiv","aktiv","Regel verwenden"),
             cb("wach halten","wach_halten","Solange ein passender Prozess läuft, geht der Mac nicht schlafen"),
             el("span",{class:"hits"},"…"), acts);
  const cols = el("div",{class:"cols"});
  const area = (label, key, ph) => {
    const w = el("div"); w.append(el("div",{class:"k"}, label));
    const t = el("textarea",{rows:String(Math.max(2, Math.min(6, r[key].length || 1))), placeholder:ph, spellcheck:"false"});
    t.value = r[key].join("\n");
    t.addEventListener("input", () => { r[key] = lines(t.value); changed(false); });
    w.append(t); return w;
  };
  cols.append(area("Suchmuster – eins pro Zeile", "muster", "z. B. falconeye  oder  re:\\bmeintool\\b"),
              area("Ausschluss – eins pro Zeile (optional)", "ausschluss", "z. B. --help"));
  card.append(top, cols);
  return card;
}

function renderRules(){
  const root = $("#rules"); if (!R.cfg) return;
  const bar = el("div",{class:"rulebar"});
  const msg = el("div",{class:"msg", id:"rulemsg", "aria-live":"polite"});
  const b = (t, id, cls, fn) => { const x = el("button",{id, class:cls||""}, t); x.addEventListener("click", fn); return x; };
  bar.append(msg,
    b("+ Neue Regel","btnNew","", () => addRule({name:uniqueName("Neue Regel"), muster:[], ausschluss:[], wach_halten:true, aktiv:true})),
    b("Verwerfen","btnDiscard","ghost", discard),
    b("Standard wiederherstellen","btnReset","ghost", resetRules),
    b("Speichern","btnSave","primary", saveRules));

  const sec1 = el("div",{class:"section"});
  sec1.append(el("h2",{},"Regeln je Dienst"));
  const hint = el("div",{class:"hint"});
  hint.append(document.createTextNode("Suchmuster werden in der Kommandozeile gesucht (Groß-/Kleinschreibung egal). Mit "),
    el("code",{},"re:"), document.createTextNode(" davor ist es ein regulärer Ausdruck. Die erste passende Regel gewinnt; Kindprozesse erben die Regel ihres Elternprozesses. Standardregeln stehen im Code unter DEFAULT_RULES."));
  const list = el("div",{class:"rules"});
  R.cfg.regeln.forEach((r,i) => list.append(ruleCard(r,i)));
  if (!R.cfg.regeln.length) list.append(el("div",{class:"empty"},"Keine Regeln – unten einen laufenden Prozess wählen oder „+ Neue Regel“."));
  sec1.append(hint, list);

  const det = el("details",{class:"section"});
  det.append(el("summary",{},"Globale Ausschlüsse (" + R.cfg.ausschluss_global.length + ")"));
  det.append(el("div",{class:"hint"},"Prozesse mit einem dieser Teilstrings werden nie gezählt – z. B. Editoren oder less, die nur eine Datei mit passendem Namen geöffnet haben."));
  const ta = el("textarea",{rows:"6", spellcheck:"false"}); ta.value = R.cfg.ausschluss_global.join("\n");
  ta.addEventListener("input", () => { R.cfg.ausschluss_global = lines(ta.value); changed(false); });
  det.append(ta);

  const sec2 = el("div",{class:"section card"});
  sec2.append(el("h2",{},"Laufende Prozesse"),
    el("div",{class:"sub"},"Aus einem laufenden Dienst eine Regel erstellen. Die Zuordnung zeigt die Wirkung der Regeln oben, auch ungespeichert."));
  const tools = el("div",{class:"proctools"});
  const search = el("input",{type:"search", placeholder:"Prozess oder Kommandozeile suchen …", "aria-label":"Prozesse filtern"});
  search.value = R.filter;
  search.addEventListener("input", () => { R.filter = search.value; renderProcs(); });
  const free = el("label"); const fc = el("input",{type:"checkbox"}); fc.checked = R.onlyFree;
  fc.addEventListener("change", () => { R.onlyFree = fc.checked; renderProcs(); });
  free.append(fc, document.createTextNode(" nur ohne Regel"));
  tools.append(search, free, el("span",{class:"hint", id:"proccount"},""));
  const wrap = el("div",{class:"tablewrap"}); wrap.style.maxHeight = "520px";
  const tbl = el("table",{class:"procs"});
  const hr = el("tr");
  for (const h of ["Prozess","CPU","RAM","Laufzeit","Regel","Kommandozeile",""]) hr.append(el("th",{},h));
  const thead = el("thead"); thead.append(hr);
  tbl.append(thead, el("tbody",{id:"procbody"}));
  wrap.append(tbl); sec2.append(tools, wrap);

  root.replaceChildren(bar, sec1, det, sec2);
  updateBar(); updateHits(); renderProcs();
}

function renderProcs(){
  const body = $("#procbody"); if (!body) return;
  const q = R.filter.trim().toLowerCase();
  let ps = R.procs;
  if (q) ps = ps.filter(p => p.cmd.toLowerCase().includes(q) || p.name.toLowerCase().includes(q));
  if (R.onlyFree) ps = ps.filter(p => !p.regel);
  $("#proccount").textContent = `${ps.length} von ${R.procs.length} (nach CPU sortiert)`;
  body.replaceChildren();
  for (const p of ps.slice(0, 200)){
    const tr = el("tr");
    const rg = el("td",{class:"rg"});
    if (p.regel){ const c = el("span",{class:"chip"}); const b = el("b"); b.style.background = ruleColor(p.regel);
      c.append(b, document.createTextNode(p.regel)); rg.append(c); }
    else rg.textContent = "–";
    const act = el("td");
    if (!p.regel){ const b = el("button",{class:"icon", title:"Regel aus diesem Prozess erstellen"}, "+ Regel");
      b.addEventListener("click", () => ruleFromProc(p)); act.append(b); }
    const cmd = el("td",{class:"cmd", title:p.cmd}, p.cmd);
    tr.append(el("td",{class:"nm"}, p.name), el("td",{}, p.cpu.toFixed(1)+" %"),
      el("td",{}, p.ram >= 1024 ? (p.ram/1024).toFixed(1)+" GB" : p.ram+" MB"), el("td",{}, p.etime), rg, cmd, act);
    body.append(tr);
  }
}

function showTab(t){
  state.tab = t;
  document.querySelectorAll(".tabs button").forEach(b => { const on = b.dataset.tab === t;
    b.classList.toggle("on", on); b.setAttribute("aria-selected", on); });
  for (const id of ["ov","hw","ol","lf","ev"]) $("#tab-" + id).hidden = t !== id;
  $("#rules").hidden = t !== "rules";
  $("#ovctl").hidden = t === "rules" || t === "lf";
  try { history.replaceState(null, "", "#" + t); } catch(e) {}
  window.scrollTo(0, 0);
  if (t === "rules"){ if (!isDirty()) loadRules().then(() => { renderRules(); testRules(); }); else renderRules(); }
  else {
    refreshOverview(true);
    if (t === "ol") { ollamaKey = ""; loadOllama(); }
    if (t === "lf") { if (!state.view) { /* noch keine Sitzungsdaten */ } loadRuns(); }
    if (t === "ev" && state.logMode === "diag") loadDiag();
  }
}
document.querySelectorAll(".tabs button").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
window.addEventListener("beforeunload", e => { if (isDirty()){ e.preventDefault(); e.returnValue = ""; } });


/* ---------------------------------------------------------------- Laden + Live-Stream */
let es = null, retryTimer = null;
state.live = false;

async function loadSessions(){
  const r = await fetch("/api/sessions"); state.sessions = await r.json();
  const s = $("#sess"); const keep = state.sel || s.value;
  s.replaceChildren();
  for (const x of state.sessions){
    const id = x.id;
    const label = `${id.slice(6,8)}.${id.slice(4,6)}.${id.slice(0,4)} ${id.slice(9,11)}:${id.slice(11,13)}`;
    s.append(el("option",{value:id}, label));
  }
  if (keep && state.sessions.some(x => x.id===keep)) s.value = keep;
  state.sel = s.value || null;
}
async function loadData(){
  if (es){ es.close(); es = null; }
  clearTimeout(retryTimer);
  if (!state.sel){ state.data = null; buildOverview(); updateLive(); return; }
  const r = await fetch("/api/data?s=" + encodeURIComponent(state.sel));
  initData(await r.json());
  buildOverview();
  connect();
}
function connect(){
  if (es) es.close();
  const D = state.data; if (!D) return;
  const sel = D.id;
  es = new EventSource(`/api/stream?s=${encodeURIComponent(sel)}&co=${D.offsets.csv}&eo=${D.offsets.ev}`);
  es.addEventListener("open", () => { state.live = true; updateLive(); });
  es.addEventListener("rows", e => {
    if (!state.data || state.data.id !== sel) return;
    const j = JSON.parse(e.data);
    const hadRows = state.data.rows.length;
    appendRows(j.rows, j.tools); state.data.offsets.csv = j.co;
    if (!hadRows) buildOverview(); else scheduleRefresh();
  });
  es.addEventListener("events", e => {
    if (!state.data || state.data.id !== sel) return;
    const j = JSON.parse(e.data);
    state.data.events.push(...j.lines); state.data.offsets.ev = j.eo;
    if (state.view) prependEvents(j.lines);
    scheduleRefresh();
  });
  es.addEventListener("session", async e => {
    const j = JSON.parse(e.data);
    const followed = state.sessions[0] && state.sessions[0].id === state.sel;
    await loadSessions();
    if (followed && j.newest !== state.sel){       // neue Watchdog-Sitzung automatisch folgen
      state.sel = j.newest; $("#sess").value = j.newest; loadData();
    }
  });
  es.addEventListener("error", () => {
    // selbst neu verbinden (mit aktuellen Offsets, damit nichts doppelt kommt)
    es.close(); es = null; state.live = false; updateLive();
    clearTimeout(retryTimer); retryTimer = setTimeout(connect, 3000);
  });
}
function updateLive(){
  const lv = $("#live"), D = state.data;
  const last = D && D.times.length ? D.times[D.times.length-1] : null;
  const fresh = last && (Date.now() - last) < Math.max(60000, 3 * 1000 * (D.meta.interval || 10));
  let text = "–";
  if (!state.live && state.data) text = "Verbindung getrennt – verbinde neu …";
  else if (last) text = (fresh ? "live" : "keine neuen Messungen") + " · letzte Messung " + hhmmss(last);
  lv.replaceChildren(el("span",{class:"dot" + (state.live && fresh ? " on" : "")}), document.createTextNode(text));
}
$("#sess").addEventListener("change", e => { state.sel = e.target.value; loadData(); });
$("#range").addEventListener("change", () => refreshOverview(true));
let rt; window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => refreshOverview(true), 150); });
document.addEventListener("visibilitychange", () => { if (!document.hidden && state.dirty) refreshOverview(true); });

// Prozessliste im Regel-Reiter: nur wenn sichtbar und die Maus nicht ueber der Tabelle ist
setInterval(() => {
  if (state.tab !== "rules" || document.hidden || R.busy) return;
  const t = document.querySelector(".procs");
  if (t && t.closest(".card").matches(":hover")) return;
  testRules();
}, 5000);
setInterval(updateLive, 15000);

(async () => {
  await loadRules(); await loadSessions(); await loadData();
  const t0 = location.hash.slice(1);
  if (["ov","hw","ol","lf","ev","rules"].includes(t0) && t0 !== "ov") showTab(t0);
})();
</script>
</body>
</html>
"""


def main():
    if sys.argv[1:] == ["--_temps"]:  # interner Aufruf von TempSensors (Kindprozess)
        try:
            print(json.dumps(_hid_read_temperatures()))
        except Exception:
            print("{}")
        return
    ap = argparse.ArgumentParser(description="Watchdog: Mac wach halten + Ressourcen protokollieren, "
                                             "solange per Regel definierte Dienste laufen.")
    ap.add_argument("-r", "--rules", default=str(DEFAULT_RULES_PATH),
                    help=f"Regeldatei (Std: {DEFAULT_RULES_PATH})")
    ap.add_argument("--list-rules", action="store_true", help="Regeln anzeigen und beenden")
    ap.add_argument("--reset-rules", action="store_true",
                    help="Regeldatei auf DEFAULT_RULES aus dem Code zuruecksetzen")
    ap.add_argument("-i", "--interval", type=float, default=10, help="Messintervall in s (Std: 10)")
    ap.add_argument("-g", "--grace", type=float, default=60,
                    help="so lange nach Ende aller Dienste noch wach halten, s (Std: 60)")
    ap.add_argument("--display", action="store_true", help="auch den Bildschirm wach halten")
    ap.add_argument("--no-temps", action="store_true", help="keine Temperatursensoren lesen")
    ap.add_argument("--log-level", choices=["debug", "info", "warn"], default="debug",
                    help="Stufe des Diagnose-Logs diagnose-<sitzung>.log (Std: debug)")
    ap.add_argument("--temp-warn", type=float, default=95,
                    help="Warnung ab dieser SoC-Temperatur in Grad C (Std: 95)")
    ap.add_argument("--no-caffeinate", action="store_true", help="nur beobachten, nicht wach halten")
    ap.add_argument("--exit-when-done", action="store_true",
                    help="beenden, wenn Dienste liefen und danach (grace) weg sind")
    ap.add_argument("--once", action="store_true", help="einmaliger Schnappschuss, dann Ende")
    ap.add_argument("--logdir", default=str(DEFAULT_LOGDIR),
                    help=f"Ziel fuer CSV/Event-Log (Std: {DEFAULT_LOGDIR})")
    ap.add_argument("--web", action="store_true",
                    help="Web-Dashboard auf http://127.0.0.1:PORT mitstarten")
    ap.add_argument("--serve", action="store_true",
                    help="NUR Web-Dashboard (Logs ansehen, Regeln bearbeiten), kein Watchdog")
    ap.add_argument("--port", type=int, default=8765, help="Port fuer das Dashboard (Std: 8765)")
    ap.add_argument("--no-browser", action="store_true", help="Browser nicht automatisch oeffnen")
    ap.add_argument("-q", "--quiet", action="store_true", help="keine Zeile pro Messung ausgeben")
    args = ap.parse_args()

    if not IS_MAC:
        print("Hinweis: kein macOS - nur Prozessdaten verfuegbar, kein caffeinate/GPU/pmset.",
              file=sys.stderr)

    store = RuleStore(args.rules)
    if args.reset_rules:
        store.reset()
        print(f"Regeln zurueckgesetzt: {store.path}")
    if store.error:
        print(f"WARNUNG: {store.error} - es gelten die zuletzt gueltigen/Standard-Regeln.",
              file=sys.stderr)
    if args.list_rules:
        print_rules(store)
        return
    if args.once:
        snapshot(store.get())
        return

    logdir = Path(args.logdir).expanduser()
    logdir.mkdir(parents=True, exist_ok=True)

    if args.serve:
        srv, url = start_web(logdir, args.port, store, not args.no_browser, background=False)
        print(f"Dashboard: {url}   (Logs: {logdir}, Regeln: {store.path})  - Beenden mit Strg+C")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print()
        return

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    csv_path = logdir / f"samples-{stamp}.csv"
    ev_path = logdir / f"events-{stamp}.log"
    csv_f = open(csv_path, "w", newline="", encoding="utf-8")
    ev_f = open(ev_path, "a", encoding="utf-8")
    cols = ["zeit", "tools_json", "cpu_pct", "kerne_aktiv", "kerne_json", "temp_json",
            "gpu_pct", "gpu_mem_mb", "ram_used_mb", "ram_total_mb",
            "mem_pressure", "swap_mb", "load1", "strom", "akku_pct", "thermik", "deckel_zu",
            "wach_gehalten", "top_cpu", "ollama_json"]
    writer = csv.writer(csv_f, delimiter=";")
    writer.writerow(cols)
    csv_f.flush()
    ev_lock = threading.Lock()
    DIAG.configure(logdir / f"diagnose-{stamp}.log", args.log_level)
    DIAG.info(f"scan_watchdog {VERSION} | Python {sys.version.split()[0]} | {sys.platform} | "
              f"Argumente: {' '.join(sys.argv[1:]) or '-'}")

    def event(msg):
        line = f"{now_str()}  {msg}"
        print(line, flush=True)
        with ev_lock:
            ev_f.write(line + "\n")
            ev_f.flush()
        (DIAG.warn if ("WARNUNG" in msg or "!!!" in msg) else DIAG.info)(msg)

    def rules_summary(cfg):
        return ", ".join(f'{r["name"]}{"" if r["wach_halten"] else " (nur messen)"}'
                         for r in cfg["regeln"] if r["aktiv"]) or "keine"

    cores = CpuCores()
    ollama = OllamaHub()
    pusage = ProcUsage()
    tpress = ThermalPressure()
    temps = TempSensors()
    if args.no_temps:
        temps.ok = False
    first_temps = temps.read() if temps.ok else None

    # Metadaten der Sitzung (Kernbezeichnungen, Rechner) fuer das Dashboard
    meta = {"version": VERSION, "start": now_str(), "interval": args.interval,
            "kerne": cores.labels, "kerntypen": cores.types,
            "modell": sysctl_str("hw.model") or "", "chip": sysctl_str("machdep.cpu.brand_string") or "",
            "ram_gb": round((sysctl_int("hw.memsize") or 0) / 2**30),
            "temp_sensoren": sorted(temps.last_raw) if first_temps else [],
            "rusage": pusage.ok, "temp_warn": args.temp_warn}
    with open(logdir / f"meta-{stamp}.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    DIAG.debug(f"Meta: {json.dumps(meta, ensure_ascii=False)}")

    caf = Caffeinator(not args.no_caffeinate, args.display)
    stats = Stats()
    tracker = RunTracker(logdir, stamp, args.interval, meta, lambda m: event(m))
    RUNS["tracker"] = tracker

    def _term(*_):  # SIGTERM (kill, launchd) wie Strg+C behandeln: sauber beenden + Zusammenfassung
        raise KeyboardInterrupt
    import signal
    signal.signal(signal.SIGTERM, _term)
    cfg = store.get()
    compiled = compile_rules(cfg)
    seen_version, last_err = store.version, store.error
    event(f"scan_watchdog {VERSION} gestartet | Intervall {args.interval:g}s | "
          f"caffeinate {'aus' if args.no_caffeinate else 'an'}")
    event(f"Regeln ({store.path}): {rules_summary(cfg)}")
    event(f"Logs: {csv_path}  |  {ev_path}")
    if cores.ok:
        kinds = core_summary([0] * len(cores.types), cores.types)
        event("Kerne: " + ", ".join(f"{k} {v['anzahl']}x" for k, v in kinds.items()
                                     if isinstance(v, dict)) + f" ({meta['chip']})")
    event("Temperatur: " + (f"{first_temps.get('sensoren', 0)} Sensoren, SoC max "
                            f"{first_temps.get('soc_max', '-')} °C" if first_temps
                            else "keine Sensoren lesbar"))
    if not pusage.ok:
        event("Hinweis: proc_pid_rusage nicht verfuegbar - RAM je Dienst = RSS statt Footprint")
    if tracker.recovered:
        event(f"{tracker.recovered} offene(r) Lauf/Läufe aus der letzten Sitzung gefunden - "
              "wird fortgesetzt, falls der Dienst noch läuft")
    event(f"Laufzeit-Protokoll: {tracker.jsonl} (wird fortgeschrieben)")
    if args.web:
        try:
            _, url = start_web(logdir, args.port, store, not args.no_browser, monitor=ollama)
            event(f"Dashboard: {url}")
        except OSError as e:
            event(f"Dashboard konnte nicht starten (Port {args.port}): {e}")

    prev_roots = {}
    prev_assign = {}
    slept_now = 0.0
    sample_no = 0
    prev_tlevel = None
    prev_pressure = None
    hot = False
    power_cache = ("?", None)
    loop_i = 0
    prev_models = {}
    prev_ocfg = {}
    prev_inst = set()
    prev_lid = None
    last_seen = None
    ever_seen = False
    last_wall, last_mono = time.time(), time.monotonic()
    first = True

    try:
        while True:
            # --- Regeln geaendert (Dashboard oder Editor)?
            store.maybe_reload()
            if store.error and store.error != last_err:
                event(f"WARNUNG Regeldatei fehlerhaft, alte Regeln bleiben aktiv: {store.error}")
            last_err = store.error
            if store.version != seen_version:
                seen_version = store.version
                cfg = store.get()
                compiled = compile_rules(cfg)
                event(f"Regeln neu geladen: {rules_summary(cfg)}")
            keep_awake = {r["name"] for r in cfg["regeln"] if r["aktiv"] and r["wach_halten"]}

            # --- Schlaf trotz Watchdog? (monotonic steht im Sleep still, Wanduhr nicht)
            w, m = time.time(), time.monotonic()
            gap = (w - last_wall) - (m - last_mono)
            last_wall, last_mono = w, m
            if not first and gap > max(30, args.interval):
                mins = gap / 60
                event(f"!!! Mac hat ca. {mins:.1f} min GESCHLAFEN (Dienste aktiv: "
                      f"{', '.join(sorted(set(prev_roots.values()))) or 'keine'})")
                evs = recent_sleep_events()
                for e in evs:
                    event(f"    pmset: {e}")
                reason = "unbekannt"
                for e in reversed(evs):
                    mm = re.search(r"due to '?([^':]+)", e)
                    if " Sleep " in f" {e} " and mm:
                        reason = mm.group(1)
                        break
                stats.sleeps.append((now_str(), round(mins, 1), reason))
                slept_now = mins
            first = False
            t_a = time.perf_counter()
            mono_dt = time.monotonic() - getattr(main, "_last_m", time.monotonic())
            main._last_m = time.monotonic()

            procs = list_processes()
            t_ps = time.perf_counter()
            groups, roots, assign = classify(procs, compiled)
            t_cls = time.perf_counter()
            active = {n: g for n, g in groups.items() if g}
            # Diagnose: welche Prozesse kamen zu welcher Regel dazu / fielen weg
            cur_assign = {pid: r for pid, r in assign.items() if r}
            for pid, r in cur_assign.items():
                if prev_assign.get(pid) != r:
                    DIAG.debug(f"Zuordnung: PID {pid} -> {r}"
                               + (" (Wurzel)" if pid in roots else " (Kindprozess)")
                               + f": {procs[pid]['cmd'][:200]}")
            for pid, r in prev_assign.items():
                if pid not in cur_assign:
                    DIAG.debug(f"Zuordnung entfernt: PID {pid} ({r})")
            prev_assign = cur_assign
            awake_now = {n for n in active if n in keep_awake}

            # --- Start/Ende von Diensten melden (nur Wurzelprozesse)
            for pid, name in roots.items():
                if pid not in prev_roots:
                    event(f"+ {name} gestartet: PID {pid}  {procs[pid]['cmd'][:160]}")
            for pid, name in prev_roots.items():
                if pid not in roots:
                    event(f"- {name} beendet: PID {pid}")
            prev_roots = roots

            # --- Wach halten
            if awake_now:
                last_seen = time.time()
                ever_seen = True
                if caf.on():
                    time.sleep(0.5)
                    ok = sleep_assertion_active()
                    event(f"caffeinate AN wegen {', '.join(sorted(awake_now))} "
                          f"(PreventUserIdleSystemSleep: {'aktiv' if ok else 'NICHT gefunden'})")
            elif last_seen and time.time() - last_seen > args.grace:
                if caf.off():
                    event("caffeinate AUS (keine Dienste mit 'wach halten' mehr aktiv)")
                if args.exit_when_done and ever_seen:
                    event("Alle Dienste fertig - Watchdog beendet sich (--exit-when-done).")
                    break

            # --- System messen
            now_t = time.time()
            loads = cores.sample()
            csum = core_summary(loads, cores.types) if loads else {}
            gpu_u, gpu_mem = gpu_stats()
            used, total, pressure, swap = mem_stats()
            if loop_i % 6 == 0:            # Strom aendert sich selten -> seltener abfragen
                power_cache = power_stats()
            src, pct = power_cache
            loop_i += 1
            tlevel = tpress.level()
            therm = THERMAL_LEVELS.get(tlevel, "?") if tlevel is not None else thermal_state()
            if therm == "normal":
                therm = "ok"
            tvals = temps.read() if temps.ok else None
            lid = lid_closed()
            load1 = os.getloadavg()[0]

            # --- Warnungen nur bei Zustandswechsel
            if tlevel is not None and tlevel != prev_tlevel:
                if prev_tlevel is not None or tlevel > 0:
                    event(f"{'WARNUNG ' if tlevel > 0 else ''}Thermischer Druck: "
                          f"{THERMAL_LEVELS.get(tlevel, tlevel)}")
                prev_tlevel = tlevel
            if pressure != prev_pressure:
                if prev_pressure is not None or pressure in ("WARN", "KRITISCH"):
                    event(f"{'WARNUNG ' if pressure in ('WARN', 'KRITISCH') else ''}"
                          f"Memory Pressure: {pressure}")
                prev_pressure = pressure
            if tvals and "soc_max" in tvals:
                if not hot and tvals["soc_max"] >= args.temp_warn:
                    hot = True
                    event(f"WARNUNG SoC-Temperatur {tvals['soc_max']} °C (>= {args.temp_warn:g})")
                elif hot and tvals["soc_max"] < args.temp_warn - 5:
                    hot = False
                    event(f"SoC-Temperatur wieder normal: {tvals['soc_max']} °C")

            if awake_now and src == "Akku" and caf.enabled:
                stats.on_battery += 1
                if stats.on_battery == 1:
                    event("WARNUNG: Akkubetrieb - caffeinate -s wirkt nur am Netzteil; "
                          "bei Deckel zu schlaeft der Mac trotzdem.")
            if lid != prev_lid and lid is not None:
                event(f"Deckel {'ZU' if lid else 'offen'}"
                      + (" - ohne externen Monitor+Netzteil schlaeft der Mac jetzt!" if lid else ""))
                prev_lid = lid
            if therm not in ("ok", "?"):
                stats.throttled += 1

            t_sys = time.perf_counter()
            orow, ohub = ollama.poll(procs, assign)
            t_ol = time.perf_counter()
            inst_now = {i["url"]: i for i in ohub["instanzen"] if i.get("erreichbar")}
            for url, ost in inst_now.items():
                tag = "" if ost.get("haupt") else f" [{url.split('//')[-1]}]"
                if url not in prev_inst and not ost.get("haupt"):
                    event(f"Ollama-Instanz erkannt: {url} (gestartet von "
                          f"{ost.get('gestartet_von') or '?'}, PID {ost.get('pid')})")
                models = sorted(f"{m['name']} ({m['vram_gb']} GB VRAM, {m['gpu_pct']} % GPU, "
                                f"Kontext {m['kontext'] or '?'})" for m in ost["modelle"])
                if models != prev_models.get(url):
                    if prev_models.get(url) is not None or models:
                        event(f"Ollama-Modelle{tag}: {', '.join(models) or 'keine geladen'}")
                    prev_models[url] = models
                if ost["einstellungen"] != prev_ocfg.get(url):
                    if prev_ocfg.get(url) is not None or ost["einstellungen"]:
                        keys = [k for k in OLLAMA_SETTINGS if k in ost["einstellungen"]][:6]
                        event(f"Ollama-Einstellungen{tag}"
                              + (" geaendert" if prev_ocfg.get(url) is not None else "")
                              + ": " + ", ".join(f"{k[7:]}={ost['einstellungen'][k]}" for k in keys))
                    prev_ocfg[url] = ost["einstellungen"]
                for lvl, txt in ost["hinweise"]:
                    if lvl == "ernst" and txt not in stats.hints:
                        stats.hints.add(txt)
                        event("WARNUNG Ollama: " + txt)
            for url in set(prev_inst) - set(inst_now):
                event(f"Ollama-Instanz beendet: {url}")
                prev_models.pop(url, None)
                prev_ocfg.pop(url, None)
            prev_inst = set(inst_now)

            # --- Werte je Dienst: Footprint (wie Aktivitaetsanzeige), exakte CPU, Disk-I/O
            tools = {}
            parts = []
            alive = set()
            for name, g in active.items():
                cpu = ram = rss = rd = wr = 0.0
                for p in g:
                    alive.add(p["pid"])
                    u = pusage.rates(p["pid"], now_t)
                    rss += p["rss_mb"]
                    if u:
                        ram += u["footprint_mb"]
                        cpu += u["cpu"] if u["cpu"] is not None else p["cpu"]
                        rd += u["rd_mbs"]
                        wr += u["wr_mbs"]
                    else:
                        ram += p["rss_mb"]
                        cpu += p["cpu"]
                tools[name] = {"n": len(g), "cpu": round(cpu, 1), "ram": round(ram),
                               "rss": round(rss), "rd": round(rd, 2), "wr": round(wr, 2)}
                stats.add(f"{name} CPU", cpu)
                stats.add(f"{name} RAM", ram / 1024)
                parts.append(f"{name[:12]} {cpu:.0f}% {gb(ram)}")
            pusage.forget_missing(alive)

            # --- Laufzeit-Protokoll je Dienst
            loaded_models = sorted({m["name"] for i in ohub.get("instanzen", []) for m in i.get("modelle", [])})
            tracker.update(mono_dt if sample_no else 0.0, tools, roots, procs,
                           {"soc": (tvals or {}).get("soc_max"), "gpu": gpu_u, "pressure": pressure,
                            "swap": swap, "therm": therm}, loaded_models, slept_now)
            slept_now = 0.0
            sample_no += 1

            # --- Zeile schreiben
            row = [now_str(), json.dumps(tools, ensure_ascii=False, separators=(",", ":")),
                   csum.get("gesamt", ""), csum.get("aktiv", ""),
                   json.dumps([round(x) for x in loads], separators=(",", ":")) if loads else "",
                   json.dumps(tvals, separators=(",", ":")) if tvals else "",
                   gpu_u if gpu_u is not None else "", f"{gpu_mem:.0f}" if gpu_mem else "",
                   f"{used:.0f}" if used else "", f"{total:.0f}" if total else "", pressure,
                   f"{swap:.0f}" if swap is not None else "", f"{load1:.2f}", src,
                   pct if pct is not None else "", therm,
                   "" if lid is None else int(lid), int(caf.active), top_processes(procs),
                   json.dumps(orow, separators=(",", ":")) if orow else ""]
            writer.writerow(row)
            csv_f.flush()

            t_end = time.perf_counter()
            ms = lambda a, b: round((b - a) * 1000)
            DIAG.debug(f"Messung {sample_no}: {ms(t_a, t_end)} ms (ps {ms(t_a, t_ps)}, Regeln {ms(t_ps, t_cls)}, "
                       f"System {ms(t_cls, t_sys)}, Ollama {ms(t_sys, t_ol)}, Rest {ms(t_ol, t_end)}) | "
                       f"{len(procs)} Prozesse | aktiv: "
                       + (", ".join(f"{n} {v['cpu']}% {v['ram']} MB" for n, v in tools.items()) or "-"))
            if (t_end - t_a) > args.interval / 2:
                DIAG.warn(f"Messung dauerte {ms(t_a, t_end)} ms - mehr als das halbe Intervall")
            stats.samples += 1
            if awake_now:
                stats.add("GPU-Auslastung", gpu_u)
                stats.add("GPU-Speicher", gpu_mem / 1024 if gpu_mem else None)
                stats.add("System-RAM belegt", used / 1024 if used else None)
                stats.add("Swap", swap / 1024 if swap is not None else None)
                stats.add("Load (1 min)", load1)
                stats.add("CPU gesamt", csum.get("gesamt"))
                stats.add("Kerne aktiv", csum.get("aktiv"))
                if tvals:
                    stats.add("SoC-Temperatur", tvals.get("soc_max"))
                stats.pressure[pressure] = stats.pressure.get(pressure, 0) + 1

            if not args.quiet:
                line = " | ".join(parts) or "keine Dienste aktiv"
                kern = (f"Kerne {csum['aktiv']}/{csum['anzahl']} aktiv {csum['gesamt']:.0f}% | "
                        if csum else "")
                temp = f"{tvals['soc_max']:.0f}°C | " if tvals and "soc_max" in tvals else ""
                print(f"{dt.datetime.now():%H:%M:%S} | {line} | {kern}{temp}GPU {gpu_u if gpu_u is not None else '-'}% "
                      f"({gb(gpu_mem)}) | RAM {gb(used)}/{gb(total)} {pressure} Swap {gb(swap)} | "
                      f"{src} {pct if pct is not None else '-'}% | {therm} | "
                      f"{'WACH' if caf.active else 'normal'}", flush=True)

            time.sleep(args.interval)
    except KeyboardInterrupt:
        print()
    finally:
        caf.off()
        tracker.finish_all()
        for ln in build_summary(stats):
            event(ln)
        DIAG.close()
        csv_f.close()
        ev_f.close()


def build_summary(stats):
    dur = (time.time() - stats.start) / 60
    out = ["=" * 70, f"ZUSAMMENFASSUNG  ({dur:.1f} min, {stats.samples} Messungen)"]
    names = []
    for key in stats.d:
        if key.endswith(" CPU"):
            names.append(key[:-4])
    for name in names:
        for key, unit, fmt in ((f"{name} CPU", "%", "{:.0f}"), (f"{name} RAM", "G", "{:.1f}")):
            ln = stats.line(key, unit, fmt)
            if ln:
                out.append("  " + ln)
    for key, unit, fmt in (("GPU-Auslastung", "%", "{:.0f}"), ("GPU-Speicher", "G", "{:.1f}"),
                           ("System-RAM belegt", "G", "{:.1f}"), ("Swap", "G", "{:.1f}"),
                           ("Load (1 min)", "", "{:.1f}"), ("CPU gesamt", "%", "{:.0f}"),
                           ("Kerne aktiv", "", "{:.1f}"), ("SoC-Temperatur", "°C", "{:.0f}")):
        ln = stats.line(key, unit, fmt)
        if ln:
            out.append("  " + ln + "   (waehrend wach gehalten)")
    if stats.pressure:
        out.append("  Memory Pressure: " + ", ".join(f"{k} {v}x" for k, v in stats.pressure.items()))
    if stats.throttled:
        out.append(f"  Thermische Drosselung in {stats.throttled} Messungen")
    if stats.on_battery:
        out.append(f"  {stats.on_battery} Messungen im Akkubetrieb waehrend wach gehalten")
    if stats.sleeps:
        out.append(f"  Ruhezustand erkannt: {len(stats.sleeps)}x")
        for t, mins, reason in stats.sleeps:
            out.append(f"    {t}  {mins} min  Grund: {reason}")
    else:
        out.append("  Kein Ruhezustand erkannt.")
    out.append("=" * 70)
    return out


def print_rules(store):
    cfg = store.get()
    print(f"Regeldatei: {store.path}\n")
    for i, r in enumerate(cfg["regeln"], 1):
        flags = ("aktiv" if r["aktiv"] else "AUS") + (", wach halten" if r["wach_halten"] else ", nur messen")
        print(f"{i:>2}. {r['name']}  [{flags}]")
        print(f"     Muster:     {', '.join(r['muster']) or '-'}")
        if r["ausschluss"]:
            print(f"     Ausschluss: {', '.join(r['ausschluss'])}")
    print(f"\nGlobale Ausschluesse: {', '.join(cfg['ausschluss_global'])}")


def snapshot(cfg):
    cores = CpuCores()
    time.sleep(0.5)
    loads = cores.sample()
    temps = TempSensors().read()
    procs = list_processes()
    groups, _, _ = classify(procs, compile_rules(cfg))
    print(f"Schnappschuss {now_str()}\n")
    for name, g in groups.items():
        if not g:
            print(f"{name}: -")
            continue
        print(f"{name}: {len(g)} Prozess(e), CPU {sum(p['cpu'] for p in g):.0f}%, "
              f"RAM {gb(sum(p['rss_mb'] for p in g))}")
        for p in sorted(g, key=lambda p: p["cpu"], reverse=True)[:10]:
            print(f"   PID {p['pid']:>6}  {p['cpu']:>6.1f}%  {gb(p['rss_mb']):>7}  "
                  f"{p['etime']:>11}  {p['cmd'][:110]}")
    gpu_u, gpu_mem = gpu_stats()
    used, total, pressure, swap = mem_stats()
    src, pct = power_stats()
    print(f"\nGPU {gpu_u if gpu_u is not None else '-'}% ({gb(gpu_mem)}) | RAM {gb(used)}/{gb(total)} "
          f"{pressure} | Swap {gb(swap)} | Load {os.getloadavg()[0]:.1f} | {src} "
          f"{pct if pct is not None else '-'}% | Thermik {thermal_state()} | "
          f"Deckel {'zu' if lid_closed() else 'offen'}")
    _, _, assign = classify(procs, compile_rules(cfg))
    _, hub = OllamaHub().poll(procs, assign)
    for ost in hub["instanzen"]:
        if not ost.get("erreichbar"):
            continue
        print(f"Ollama-Instanz {ost['url']} (gestartet von {ost.get('gestartet_von') or '?'})")
        for r in ost.get("runner", []):
            print(f"   Runner PID {r['pid']}: " + ", ".join(f"{k}={v}" for k, v in r.items() if k != "pid"))
        print(f"Ollama {ost.get('version', '?')}: " + (", ".join(
            f"{m['name']} {m['vram_gb']} GB, {m['gpu_pct']} % GPU, Kontext {m['kontext']}"
            for m in ost["modelle"]) or "kein Modell geladen"))
        for k in OLLAMA_SETTINGS:
            if k in ost["einstellungen"]:
                print(f"   {k} = {ost['einstellungen'][k]}")
        for lvl, txt in ost["hinweise"]:
            print(f"   [{lvl}] {txt}")
    if loads:
        cs = core_summary(loads, cores.types)
        print(f"Kerne: {cs['aktiv']}/{cs['anzahl']} aktiv, gesamt {cs['gesamt']:.0f}% | "
              + "  ".join(f"{lb}:{v:.0f}%" for lb, v in zip(cores.labels, loads)))
    if temps:
        print("Temperatur: " + ", ".join(f"{k} {v}" + ("" if k == "sensoren" else " °C")
                                         for k, v in temps.items()))
    tp = ThermalPressure().level()
    if tp is not None:
        print(f"Thermischer Druck: {THERMAL_LEVELS.get(tp, tp)}")
    print("Top-CPU: " + top_processes(procs, 5))
    if IS_MAC:
        print("Schlaf-Verhinderung aktiv (irgendein Prozess): "
              + ("ja" if sleep_assertion_active() else "nein"))


if __name__ == "__main__":
    main()
