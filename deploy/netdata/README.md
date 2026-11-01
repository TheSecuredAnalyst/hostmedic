# Netdata → hostmedic

Netdata detects (per-second metrics, 300+ stock alarms); hostmedic responds.
Netdata runs as the `netdata` user, so it can't fix anything itself. It drops a trigger into
`/var/lib/hostmedic/inbox` (mode 1733), and the root watcher runs a cycle within ~10 s.
The trigger text is only logged and never reaches the AI, so a trigger can only cause a normal scan.

1. `sudo apt install netdata`
2. `sudo /etc/netdata/edit-config health_alarm_notify.conf` and set:

```bash
SEND_CUSTOM="YES"
DEFAULT_RECIPIENT_CUSTOM="hostmedic"

custom_sender() {
    # only act on problems, not recoveries
    [ "${status}" = "CRITICAL" ] || [ "${status}" = "WARNING" ] || return 0
    /usr/local/bin/hostmedic trigger --reason "netdata: ${name} ${status} on ${chart} (${value_string})" \
        && sent=$((sent + 1))
}
```

3. `sudo systemctl restart netdata`, then test it: `sudo -u netdata /usr/local/bin/hostmedic trigger --reason test`
   and watch `journalctl -u hostmedic-watch -f`.
