# Changelog

## 0.2.0 — 2026-10-19
### Added
- External sensors: needrestart, Lynis, debsums, rmlint (duplicates), smartmontools, early-OOM daemon check; `hostmedic sensors`.
- Rollback: Timeshift snapshot before package changes (`rollback.*` config); undo journal with `hostmedic undo [id]`
  for kill (relaunch), renice, apt autoremove (reinstall), purge residual configs (tarball restore).
- Noise control: `hostmedic ack/unack/acks` with fingerprint globs and expiry; acked findings are never remediated.
- Escalation ladder for CPU hogs: renice first, kill only after 3x the sustain window.
- Trigger inbox + `hostmedic trigger`, `hook-unit` and `hostmedic-onfailure@.service` for systemd OnFailure=; Netdata recipe.
- `du -i` hands off to gdu/ncdu.
### Changed
- One finding per failed unit, summarised with the real error line instead of systemd boilerplate.
- Flatpak check only flags GNOME/KDE platforms that no app uses (it used to fire every time).
- Locks are held per action, not per session: an interactive `fix` waiting at a prompt no longer blocks the watcher.

## 0.1.0 — 2026-10-19
- Initial release: vitals watcher, weekly check-up with HTML report, policy-gated action catalogue, Ollama/Anthropic AI.
