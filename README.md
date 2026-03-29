# proc-signal-tracer

Trace Unix signals sent to processes in real time. Because sometimes you need to know why your process just disappeared.

## What This Does

This tool monitors Linux processes and tells you when signals are being sent around. Think of it like `strace` but focused specifically on signals, and it watches the whole system instead of just one process you spawn.

Useful for:
- Debugging why a process keeps getting killed
- Finding out who's sending SIGKILL to your app
- Monitoring process lifecycle events (fork, exec, exit)
- General "what the hell is happening" situations

## Quick Start

```bash
# Needs root for full visibility
sudo python3 proc_signal_tracer.py

# Watch specific PIDs
sudo python3 proc_signal_tracer.py -p 1234 -p 5678

# Just monitor /proc without netlink
python3 proc_signal_tracer.py --no-connector
```

## How It Works

Three monitoring approaches running in parallel:

### 1. Netlink Connector
Listens to kernel process events via `NETLINK_CONNECTOR`. This gives us:
- Fork events (new processes)
- Exec events (program changes)
- Exit events (including which signal killed it)

This is the most reliable source for exit signals.

### 2. /proc Status Monitoring
Polls `/proc/[pid]/status` looking at the `SigPnd` (pending signals) field. When a signal is pending but not yet handled, we catch it. Good for seeing signals before they're processed.

### 3. Process Lifecycle Tracking
Watches `/proc` directory for processes appearing and disappearing. Basic but effective for catching forks and exits when other methods miss them.

## Output

```
[2026-03-29 14:23:01] FORK: New process PID 4521 (bash)
[2026-03-29 14:23:02] PENDING: SIGTERM -> PID 4521 (bash)
[2026-03-29 14:23:02] SIGNAL: PID 4521 (bash) killed by SIGTERM
[2026-03-29 14:23:02] EXIT: Process PID 4521 terminated
```

## CLI Options

```
-p, --pid        Target specific PID(s), can use multiple times
--no-connector   Skip netlink connector (less privileged)
--no-proc        Skip /proc monitoring
-v, --verbose    More detailed output
```

## Requirements

- Linux (uses netlink and /proc, so no macOS/Windows)
- Python 3.6+
- Root recommended (can run without but you'll miss some processes)

No external dependencies. Everything is stdlib.

## Limitations

- Can't see signals that are immediately handled (no time to detect pending)
- Some processes hide from /proc (kernel threads, certain containers)
- Without root, you only see processes you own
- Netlink connector might not be available on all kernels

## Why I Made This

Spent two hours debugging why my service kept restarting. Turned out systemd was sending SIGTERM every 30 seconds. Would have found it in 2 minutes with this tool.

Also useful for catching rogue scripts that `kill -9` everything.

## License

Do whatever you want with it.
