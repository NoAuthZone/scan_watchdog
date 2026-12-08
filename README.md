# scan_watchdog

Keeps your Mac awake while analysis services such as **FalconEye**, **Flowtrace**, **Coderaster** or **hatch** are running, and records which resources they use: CPU, cores, RAM, GPU, temperature, disk and Ollama. It comes with a local web dashboard and a run log that is kept across sessions.

- **A single file:** `scan_watchdog.py`, Python standard library only, nothing to install
- **Built for macOS (Apple Silicon).** On Linux, processes, cores, RAM and temperature work in a reduced form.
- **No `sudo` required**
- **Dashboard is local only:** bound to `127.0.0.1`

Version: 1.7 · German version: [README.de.md](README.de.md)

> The dashboard and log messages are in German. Where this README refers to UI elements, the German label is given in quotes.

---

## Contents

- [Quick start](#quick-start)
- [What is measured](#what-is-measured)
- [Rules (which services are watched)](#rules)
- [Web dashboard](#web-dashboard)
- [Run log](#run-log)
- [Diagnostic log](#diagnostic-log)
- [Ollama](#ollama)
- [Files and locations](#files-and-locations)
- [Command line](#command-line)
- [Limitations](#limitations)
- [Security](#security)
- [Troubleshooting](#troubleshooting)

---

## Quick start

```bash
# watchdog + dashboard (opens http://127.0.0.1:8765 in the browser)
python3 scan_watchdog.py --web

# terminal only
python3 scan_watchdog.py

# one-off snapshot: services, cores, temperature, Ollama
python3 scan_watchdog.py --once

# dashboard only, e.g. to look at old logs or edit rules
python3 scan_watchdog.py --serve
```

Stop with **Ctrl+C** (or `kill`). On exit a summary is printed. Services that are still running are marked in the run log and continued on the next start.

Typical use: start the watchdog with `--web` in its own terminal, then start your scans as usual. As soon as a watched service runs, the watchdog keeps the Mac awake via `caffeinate`. Once the last service has been gone for 60 s, the Mac may sleep again.

---

## What is measured

| Area | Values | Source |
|---|---|---|
| **Services** (per rule, incl. child processes) | CPU (exact CPU time), RAM as memory footprint like Activity Monitor, RSS, disk read/write, process count | `ps`, `proc_pid_rusage` |
| **Cores** | load per logical core, split into efficiency/performance cores; number of active cores (≥ 10 % load) | `host_processor_info` |
| **Temperature** | SoC (highest/average die sensor), battery, SSD; thermal pressure | IOKit sensors (read in a child process), `notify` |
| **System** | RAM used, memory pressure, swap, load, GPU utilisation and memory, power (AC/battery), lid closed/open | `vm_stat`, `sysctl`, `ioreg`, `pmset` |
| **Sleep** | detects when the Mac slept anyway, with duration and reason from `pmset -g log` | wall clock vs. monotonic clock |
| **Ollama** | all local instances, loaded/installed models, settings, runner processes, requests and response times | Ollama API, `server.log`, `lsof` |

Default sampling interval: 10 s (`-i`).

---

## Rules

A rule describes one service. Matching is done against the **command line** of each process.

| Field | Meaning |
|---|---|
| `name` | display name (unique) |
| `muster` (patterns) | list of patterns. Plain = substring, case-insensitive. Prefixed with `re:` = regular expression, e.g. `re:\bflowtrace(\.py)?\b` |
| `ausschluss` (exclude) | if one of these matches, the process does **not** belong to the rule |
| `wach_halten` (keep awake) | `true` = the Mac does not sleep while the service runs |
| `aktiv` (active) | `false` = rule is ignored |

**Order matters:** the first matching rule wins. Child processes (workers, subprocesses) inherit their parent's rule unless they match a rule themselves.

### Default rules (in code: `DEFAULT_RULES`)

| Rule | Patterns | keeps awake |
|---|---|---|
| FalconEye | `falconeye` | yes |
| Flowtrace | `flowtrace` | yes |
| Coderaster | `coderaster` | yes |
| hatch | `hatch_dataroom`, `hatch-dataroom`, `hatch.dataroom` | yes |
| LLM-Backend | `ollama`, `llama-server`, `lm studio`, `mlx_lm`, `vllm`, … | no, measured only |

The hatch rule deliberately does not use just `hatch`, because that would also match the Python build tool Hatch.

There are also **global excludes** (`DEFAULT_GLOBAL_EXCLUDES`) such as editors, `less` or `grep`, so that e.g. `vim falconeye.py` is not counted as a scan.

### Editing rules

On first start the default rules are copied to
`~/Library/Application Support/scan_watchdog/rules.json`. From then on that file applies. You can edit it in three ways:

- **in the dashboard**, tab **"Regeln"** (Rules): edit, reorder, delete; matches are shown live, even before saving. Clicking **"+ Regel"** on a running process creates a rule from it.
- **directly in `rules.json`**: if the file is invalid, the last valid rules stay active and a warning is shown.
- **from the command line**:
  ```bash
  python3 scan_watchdog.py --list-rules    # show rules + path
  python3 scan_watchdog.py --reset-rules   # reset to DEFAULT_RULES
  ```

A running watchdog picks up changed rules **immediately, without a restart**.

Example of a custom entry in `rules.json`:

```json
{
  "name": "MyScanner",
  "muster": ["myscanner.py", "re:\\bsemgrep\\b"],
  "ausschluss": ["--help", "--version"],
  "wach_halten": true,
  "aktiv": true
}
```

---

## Web dashboard

Start with `--web` (together with the watchdog) or `--serve` (dashboard only). Address: `http://127.0.0.1:8765` (change with `--port`).

The page does **not** reload. New samples arrive via Server-Sent Events and only the parts that changed are redrawn. A chart under the mouse pointer waits before redrawing.

| Tab | Content |
|---|---|
| **Übersicht** (Overview) | key figures (Mac kept awake?, services, CPU, temperature, RAM, GPU, sleep), **"Auffälligkeiten"** (issues) with a link to the relevant tab, latest events, services table, CPU and RAM per service |
| **Hardware** | bars per core (now / average / maximum), active cores and load per core type, temperature with warning threshold, GPU, memory, per-core heatmap |
| **Ollama** | switch between instances, key figures (model, memory, context, parallel, keep-alive), assessment, models in memory with their runner, settings, installed models, response times |
| **Läufe** (Runs) | run log: services running now, summary per service, timeline "when did what run", all runs with details, download as CSV/JSONL |
| **Log** | **"Ereignisse"** (events, filterable by warnings, sleep, services, Ollama, system) or **"Diagnose-Log"** (diagnostic log, filter by level, searchable) |
| **Regeln** (Rules) | rule editor and list of running processes |

Session and time range (15 min / 1 h / 6 h / all) can be chosen at the top. The active tab is kept in the URL (`#hw`, `#ol`, …) and survives a reload. The dashboard automatically follows a newly started watchdog session and adapts to the Mac's light/dark mode.

**Core colours:** fixed, labelled levels: *inactive < 10 %* (grey), *10–25 %*, *25–50 %*, *50–80 %* and *> 80 %* (increasingly dark blue).

---

## Run log

A **run** is the period during which a service has at least one process. When a run ends, one entry is **appended** to

- `laeufe.jsonl` (one JSON line per run) and
- `laeufe.csv` (semicolon-separated, for Excel/Numbers/pandas)

across all sessions.

| Field | Meaning |
|---|---|
| `dienst`, `start`, `ende`, `dauer_s`, `dauer` | service and runtime. If the service started before the watchdog, the real process start time is used. |
| `status` | `beendet` (finished), `beendet, während der Watchdog aus war` (finished while the watchdog was off), `unterbrochen (Watchdog nicht sauber beendet)` (interrupted, watchdog did not exit cleanly) |
| `vor_watchdog_gestartet`, `beobachtet_s` | whether the service was already running; how long it was actually measured |
| `cpu_avg_pct`, `cpu_max_pct` | CPU in % (100 % = one core) |
| `cpu_kernstunden` | total compute used, in core hours (1.0 = one core fully busy for one hour) |
| `ram_avg_mb`, `ram_max_mb`, `rss_max_mb` | memory footprint avg/max, RSS max |
| `disk_gelesen_mb`, `disk_geschrieben_mb` | data read/written during the run |
| `soc_temp_max`, `gpu_avg_pct`, `gpu_max_pct` | heat and GPU during the run |
| `mem_pressure_max`, `swap_max_mb`, `thermik_max` | worst state during the run |
| `schlafphasen`, `geschlafen_min` | sleep despite the watchdog |
| `ollama_modelle` | models loaded during the run |
| `befehl`, `pids`, `sitzung`, `rechner`, `watchdog_version` | origin (command, PIDs, session, machine, version) |

**Watchdog restarts:** if a service keeps running while the watchdog is stopped, the run is stored as *paused* in `laeufe-aktiv.json`. On the next start the **same run is continued** if the process is still alive, otherwise it is closed. This gives exactly one entry per run. Nothing is lost after a crash either, because `laeufe-aktiv.json` is written every 30 s.

Analysis example with pandas:

```python
import pandas as pd
df = pd.read_json("~/Library/Logs/scan_watchdog/laeufe.jsonl", lines=True)
df.groupby("dienst")[["dauer_s", "cpu_kernstunden", "ram_max_mb"]].agg(["count", "sum", "mean", "max"])
```

---

## Diagnostic log

`diagnose-<session>.log`. Set the level with `--log-level debug|info|warn` (default `debug`).

| Level | Content |
|---|---|
| `DEBUG` | rule assignments (which PID matched which rule, root or child process, when it was removed), Ollama discovery (candidates, instances, ignored ports), duration of every sample broken down by step, errors from helper tools (`lsof`, `ioreg`, …) |
| `INFO` | all events, start and end of runs, stored run entries |
| `WARN` | warnings, e.g. heat, memory pressure, sleep, Ollama problems, samples taking longer than half the interval |

Format: `2026-12-08 10:15:02.123 DEBUG Zuordnung: PID 4711 -> FalconEye (Wurzel): python3 falconeye.py …`
The file is rotated at 20 MB (`.log.1`). In the dashboard: tab **Log**, then **"Diagnose-Log"**.

---

## Ollama

The watchdog only **reads** Ollama, it changes nothing.

- **All instances:** some tools (e.g. Coderaster) start their **own `ollama serve`** on a free port. The watchdog finds these instances through the listening ports of Ollama and rule processes (`lsof`) and a request to `/api/version`. The menu bar app itself (`Ollama.app/Contents/MacOS/Ollama`) is not counted as an instance.
- **Per instance:**
  - version, PID, command, who started it
  - **in memory** (like `ollama ps`): engine (e.g. MLX), quantisation, memory used, GPU share, context active/max, unload time
  - **runner processes:** one per loaded model, on its own port (this is normal), with context size and parallelism
  - **installed** (like `ollama list`)
  - **settings:** from the `server config` line in `~/.ollama/logs/server.log`. For other instances they are taken from the server process environment.
- **Assessment:** hints, e.g. when a model is not fully on the GPU, uses a large share of RAM, has a tight context, when `OLLAMA_NUM_PARALLEL > 1` multiplies memory use or keep-alive is short. There is also a **security warning** if Ollama listens on `0.0.0.0` or `OLLAMA_ORIGINS` allows any website.
- **Requests/response times:** from the `[GIN]` lines in `server.log`, so for the main instance only and only from the watchdog's start onwards.

Local requests to Ollama **never go through a system proxy** (e.g. Burp).

Changing settings of the Ollama app (does not affect instances that a tool starts itself):

```bash
launchctl setenv OLLAMA_KEEP_ALIVE 30m
launchctl setenv OLLAMA_KV_CACHE_TYPE q8_0
# then restart the Ollama app
```

---

## Files and locations

| File | Content |
|---|---|
| `~/Library/Application Support/scan_watchdog/rules.json` | rules |
| `~/Library/Logs/scan_watchdog/samples-<session>.csv` | samples per interval (semicolon, JSON columns for services/cores/temperature/Ollama) |
| `~/Library/Logs/scan_watchdog/events-<session>.log` | events |
| `~/Library/Logs/scan_watchdog/diagnose-<session>.log` | diagnostic log |
| `~/Library/Logs/scan_watchdog/meta-<session>.json` | chip, cores, sensors, interval of the session |
| `~/Library/Logs/scan_watchdog/laeufe.jsonl` / `laeufe.csv` | run log (appended across sessions) |
| `~/Library/Logs/scan_watchdog/laeufe-aktiv.json` | open/paused runs (managed automatically) |

`<session>` = start time of the watchdog, e.g. `20261208-091500`. Locations can be changed with `--logdir` and `--rules`.

---

## Command line

| Option | Default | Meaning |
|---|---|---|
| `--web` | – | start the dashboard as well |
| `--serve` | – | dashboard only, no watchdog |
| `--port PORT` | 8765 | dashboard port |
| `--no-browser` | – | do not open the browser automatically |
| `-i`, `--interval` | 10 | sampling interval in seconds |
| `-g`, `--grace` | 60 | keep awake this long after all services have ended (s) |
| `--display` | – | keep the display awake too |
| `--no-caffeinate` | – | observe only, do not keep awake (for finding causes) |
| `--exit-when-done` | – | exit once all services have finished |
| `--once` | – | one-off snapshot |
| `-r`, `--rules` | see above | rules file |
| `--list-rules` / `--reset-rules` | – | show / reset rules |
| `--logdir` | see above | target for logs and run log |
| `--log-level` | `debug` | level of the diagnostic log |
| `--no-temps` | – | do not read temperature sensors |
| `--temp-warn` | 95 | warn above this SoC temperature (°C) |
| `-q`, `--quiet` | – | no line per sample in the terminal |

---

## Limitations

- **Lid closed / battery:** `caffeinate -s` only works on AC power. With the lid closed, the Mac still sleeps without a power adapter and external display. The watchdog warns about both.
- **Core types:** the E/P core mapping assumes that macOS numbers the efficiency cores first. Check with `--once`.
- **Temperature:** sensors are read through an undocumented macOS interface, in a separate child process. If it fails, the watchdog continues without temperature.
- **RAM per service:** footprint and CPU time are only available for your own processes. For other users' processes, RSS and the `ps` CPU value are used. With MLX models, GPU memory does not necessarily count towards the runner's RSS; the real usage is shown by Ollama itself (Ollama tab) or the "System-RAM" curve.
- **First rule wins:** an Ollama server started by a tool counts towards the *LLM-Backend* rule, not the tool. The dashboard still shows who started it.
- **Power draw** (watts) is not measured; that would require `sudo powermetrics`.

---

## Security

- The dashboard binds **to `127.0.0.1` only**.
- A Host header check prevents DNS rebinding.
- **State-changing requests** (saving rules) require a custom header, a JSON body and no foreign `Origin`, so CSRF from other websites is not possible.
- Strict Content Security Policy; content from logs and processes is inserted as text only.
- Session names are validated against a fixed pattern, so the path cannot be used to reach other files.
- Requests to Ollama go directly to localhost without a proxy.

---

## Troubleshooting

| Problem | What to check |
|---|---|
| A service is not detected | tab **"Regeln"**: find the process in the list and look at the rule's matches; filter the diagnostic log for `Zuordnung` |
| The Mac sleeps anyway | tab **Log**, filter *"Ruhezustand"* (sleep): reason from `pmset` (e.g. `Clamshell Sleep` = lid closed); power/lid status in the overview |
| Ollama shows no model | the model may have been unloaded after keep-alive; select another instance in the Ollama tab; `ollama ps` or `curl -s http://127.0.0.1:<port>/api/ps` |
| A second Ollama instance is missing | `lsof -nP -iTCP -sTCP:LISTEN \| grep -i ollama`; filter the diagnostic log for `Ollama-Suche` |
| Sampling is slow | diagnostic log: `Messung …: … ms (ps …, Regeln …, System …, Ollama …)` |
| "Address already in use" | another watchdog/dashboard is still running, or change `--port` |
| Rules file broken | warning in terminal/dashboard; `--reset-rules` restores the defaults |
