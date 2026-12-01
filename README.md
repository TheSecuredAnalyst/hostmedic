# hostmedic

Detects **and fixes** Ubuntu problems: a full disk, runaway processes, failed services, outdated or redundant packages. An AI co-pilot (local Ollama by default, Anthropic optional) diagnoses problems and picks fixes. It works in two layers:

| Layer | Command | When | What it checks |
|---|---|---|---|
| **Vitals** | `hostmedic watch` (service) | every 60 s | disk & inodes, RAM/swap, load, CPU/RAM-hog processes, zombies, failed units, OOM kills, temperature |
| **Check-up** | `hostmedic checkup` (weekly timer) | Sundays 10:00 | outdated & security updates, reboot-required, old kernels, orphan packages, leftover configs, broken dpkg, journal/apt/snap/docker/flatpak junk, oversized logs, duplicate files, stale `node_modules`/venvs, old installers in Downloads, large files untouched for 6 months, SMART disk health, battery wear, firmware updates, firewall/auto-update posture, exposed ports, boot time |

The check-up writes an HTML report with a deterministic health score and an AI "doctor's summary".

## Safety model

1. **Fixed action catalogue.** The AI never writes shell commands. It can only choose from the actions listed by `hostmedic actions`. Each action validates its own parameters: paths must stay inside allowed directories, unit names are checked against a regex, and the process name and start time must match so a reused PID can't be hit.
2. **Risk tiers** (`safe` / `moderate` / `destructive`) and a policy gate. `auto` mode only runs actions up to `policy.max_auto_risk`. Everything above that is asked about on a TTY or queued for `hostmedic approve <id>`.
3. **Protected processes, users and services.** These are never touched. PID 1, kernel threads and hostmedic's own parent chain are always protected.
4. **AI proposals are filtered.** A proposal is dropped if it names an unknown action, a PID that isn't in the evidence, an unexpected parameter, or has confidence below the threshold.
5. **Cooldowns and limits.** Each action has a cooldown and each cycle has a maximum number of actions. Disk cleanup stops as soon as usage is healthy again.
6. **Dry-run and audit.** Every action supports `--dry-run`. Every decision goes to an append-only JSONL audit log (`hostmedic history`).
7. **User data is report-only.** Duplicates, old downloads and large files are listed for you and never deleted automatically.

## Built on proven tools

hostmedic doesn't reinvent detection. It uses established tools as sensors when they are installed and falls back to built-in checks when they aren't. Run `hostmedic sensors` to see what's present and what to install.

| Tool | Used for |
|---|---|
| smartmontools | disk health / SSD wear |
| needrestart | services still running outdated libraries after updates |
| Lynis | security hardening audit, refreshed weekly |
| debsums | modified or tampered package files |
| rmlint | fast duplicate detection |
| gdu / ncdu | `hostmedic du -i` drill-down |
| Timeshift | system snapshot before package changes |
| systemd-oomd / earlyoom | millisecond-level OOM response (hostmedic checks that one is running) |
| Netdata | per-second alarms that trigger hostmedic ([deploy/netdata](deploy/netdata/README.md)) |
| systemd `OnFailure=` | instant reaction to a failed unit (`sudo hostmedic hook-unit nginx.service`) |

## Reversible by default

- **Package changes** (`apt_autoremove`, `purge_residual_configs`, `security_updates`) take a Timeshift snapshot first when Timeshift is set up. Set `rollback.require_snapshot: true` to refuse these changes when no snapshot could be taken.
- **Targeted undo records** are kept for 30 days:
  - `kill_process` saves the command line, working directory and a short list of safe environment variables (never tokens), so the process can be relaunched as its original user.
  - `renice_process` restores the previous nice value.
  - `apt_autoremove` reinstalls the removed packages and marks them as automatically installed again.
  - `purge_residual_configs` tars up the config files first so they can be restored.
- `hostmedic undo` lists the records; `hostmedic undo <id>` reverts one.

## Noise control

- `hostmedic ack 'failed_unit:vmware.service' --for 30d --note "not used"` hides a known finding. Patterns are globs matched against the finding's fingerprint (shown in the report).
- `hostmedic acks` and `hostmedic unack <pattern>` list and remove acknowledgements. `scan --all` shows hidden findings.
- CPU hogs are handled step by step: first a renice, and only if the process is still hogging after 3× the sustain window is a kill suggested (a kill still needs approval by default).

## Usage

```bash
hostmedic scan                      # vitals, changes nothing
hostmedic checkup --open            # full check-up -> HTML report
sudo hostmedic fix --dry-run        # what would be done
sudo hostmedic fix                  # asks before each action
sudo hostmedic fix --checkup        # treat check-up findings too (updates, autoremove, leftovers…)
sudo hostmedic run journal_vacuum target_mb=300
hostmedic ask "why is my laptop slow right now?"
hostmedic pending / approve <id> / reject <id>
hostmedic history
hostmedic undo [id]
hostmedic ack <fingerprint-glob> --for 7d
hostmedic sensors
hostmedic du -i /var                # interactive with gdu/ncdu
hostmedic trigger --reason "..."    # ask the watcher for an immediate cycle
```

## Install as a service

```bash
git clone https://github.com/TheSecuredAnalyst/hostmedic && cd hostmedic
sudo ./deploy/install.sh                # /opt/hostmedic venv, /etc/hostmedic/config.yaml, watch service + weekly timer
sudo ./deploy/install.sh --no-services  # program only: install or repair, leave services as they are
journalctl -u hostmedic-watch -f
```

Re-run the installer after a system Python upgrade: it rebuilds the virtual environment.

## Use it from a web page: hostwatch

[hostwatch](https://github.com/TheSecuredAnalyst/hostwatch) is a friendly web dashboard that explains in plain English what your PC is doing. Its **Fix this** and **Free up space** buttons go through hostmedic's action catalogue, so the same safety model applies.

- **Clean-ups that need root** run the root-owned `/opt/hostmedic/bin/hostmedic` through `pkexec`. The installer adds a polkit action (`deploy/org.hostmedic.run.policy`), so the password prompt shows the exact command it's asking to run.
- **The copy in a user's home directory is never run as root.** Anything running as that user could edit it.

The default installed config is `mode: auto` with `max_auto_risk: safe`. Cache, journal and tmp cleanups run unattended. Restarts, kills, autoremove and updates are queued for your approval, and you get a desktop notification when that happens.

## Dev

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```

## License

MIT, see [LICENSE](LICENSE).
