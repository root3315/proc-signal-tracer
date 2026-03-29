#!/usr/bin/env python3
"""
proc-signal-tracer: Trace Unix signals sent to processes in real time.
Uses Linux audit subsystem and /proc filesystem monitoring.
"""

import os
import sys
import time
import signal
import struct
import socket
import argparse
import threading
import ctypes
from datetime import datetime
from collections import defaultdict

AUDIT_NETLINK = 9
AUDIT_FILTER_TASK = 2
AUDIT_FILTER_EXIT = 4
NLMSG_DONE = 3
NLMSG_ERROR = 2
AUDIT_MESSAGE_START = 1000
AUDIT_FIRST_USER_MSG = 1100
AUDIT_ANOM_ABEND = 1705

SOL_NETLINK = 270
NETLINK_ADD_MEMBERSHIP = 1
NETLINK_DROP_MEMBERSHIP = 2

CN_IDX_PROC = 1
CN_VAL_PROC = 1
NETLINK_CONNECTOR = 9
NLMSG_HDRLEN = 16

CNM_MSG = 2
PROC_CN_MCAST_LISTEN = 1
PROC_CN_MCAST_IGNORE = 2

PROC_EVENT_NONE = 0x00000000
PROC_EVENT_FORK = 0x00000001
PROC_EVENT_EXEC = 0x00000002
PROC_EVENT_EXIT = 0x00000004

SIGNAL_NAMES = {
    1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL",
    5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE",
    9: "SIGKILL", 10: "SIGUSR1", 11: "SIGSEGV", 12: "SIGUSR2",
    13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM", 16: "SIGSTKFLT",
    17: "SIGCHLD", 18: "SIGCONT", 19: "SIGSTOP", 20: "SIGTSTP",
    21: "SIGTTIN", 22: "SIGTTOU", 23: "SIGURG", 24: "SIGXCPU",
    25: "SIGXFSZ", 26: "SIGVTALRM", 27: "SIGPROF", 28: "SIGWINCH",
    29: "SIGIO", 30: "SIGPWR", 31: "SIGSYS", 34: "SIGRTMIN",
}

class NetlinkHeader(ctypes.Structure):
    _fields_ = [
        ("nlmsg_len", ctypes.c_uint32),
        ("nlmsg_type", ctypes.c_uint16),
        ("nlmsg_flags", ctypes.c_uint16),
        ("nlmsg_seq", ctypes.c_uint32),
        ("nlmsg_pid", ctypes.c_uint32),
    ]

class CnMsg(ctypes.Structure):
    _fields_ = [
        ("id", ctypes.c_uint32 * 2),
        ("seq", ctypes.c_uint32),
        ("ack", ctypes.c_uint32),
        ("len", ctypes.c_uint16),
        ("flags", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
    ]

class ProcEvent(ctypes.Structure):
    _fields_ = [
        ("what", ctypes.c_uint32),
        ("cpu", ctypes.c_uint32),
        ("process_pid", ctypes.c_uint32),
        ("process_tgid", ctypes.c_uint32),
    ]

class ForkProcEvent(ctypes.Structure):
    _fields_ = [
        ("parent_pid", ctypes.c_uint32),
        ("parent_tgid", ctypes.c_uint32),
    ]

class ProcEventFork(ctypes.Structure):
    _fields_ = [
        ("event", ProcEvent),
        ("fork", ForkProcEvent),
    ]

class ProcEventExit(ctypes.Structure):
    _fields_ = [
        ("event", ProcEvent),
        ("exit_code", ctypes.c_uint32),
        ("exit_signal", ctypes.c_uint32),
    ]


def get_process_name(pid):
    try:
        with open(f"/proc/{pid}/comm", "r") as f:
            return f.read().strip()
    except (FileNotFoundError, PermissionError):
        return "<unknown>"


def get_process_cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "r") as f:
            cmdline = f.read().replace("\x00", " ").strip()
            return cmdline[:60] + "..." if len(cmdline) > 60 else cmdline
    except (FileNotFoundError, PermissionError):
        return ""


def format_signal(sig_num):
    if sig_num == 0:
        return "EXIT"
    return SIGNAL_NAMES.get(sig_num, f"SIG{sig_num}")


def print_signal_event(signal_num, target_pid, source_pid=None, action="SENT"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target_name = get_process_name(target_pid)
    target_cmd = get_process_cmdline(target_pid)
    
    sig_str = format_signal(signal_num)
    
    if source_pid:
        source_name = get_process_name(source_pid)
        print(f"[{timestamp}] {action}: {sig_str} -> PID {target_pid} ({target_name}) from PID {source_pid} ({source_name})")
    else:
        print(f"[{timestamp}] {action}: {sig_str} -> PID {target_pid} ({target_name}) {target_cmd}")


def monitor_proc_signals(stop_event, target_pids=None):
    """Monitor /proc for process changes and signal-related events."""
    known_pids = set()
    signal_counts = defaultdict(int)
    
    try:
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                known_pids.add(int(entry))
    except PermissionError:
        pass
    
    while not stop_event.is_set():
        try:
            current_pids = set()
            for entry in os.listdir("/proc"):
                if entry.isdigit():
                    current_pids.add(int(entry))
            
            new_pids = current_pids - known_pids
            gone_pids = known_pids - current_pids
            
            for pid in new_pids:
                if target_pids is None or pid in target_pids:
                    pname = get_process_name(pid)
                    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    print(f"[{ts}] FORK: New process PID {pid} ({pname})")
            
            for pid in gone_pids:
                if target_pids is None or pid in target_pids:
                    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    print(f"[{ts}] EXIT: Process PID {pid} terminated")
            
            known_pids = current_pids
            
        except PermissionError:
            pass
        except Exception as e:
            pass
        
        time.sleep(0.5)


def setup_audit_filter():
    """Set up audit filter to capture signal events."""
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_AUDIT)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
        
        seq = 1
        nlmsg_type = 1004
        
        filter_data = struct.pack("IIIIII", 
            6, 4, 0, 0, 0, 0
        )
        
        nlhdr_len = 16 + len(filter_data)
        nlhdr = struct.pack("IHHII", nlhdr_len, nlmsg_type, 0, seq, 0)
        
        sock.send(nlhdr + filter_data)
        sock.close()
        return True
    except (PermissionError, OSError) as e:
        return False


def monitor_netlink_connector(stop_event, target_pids=None):
    """Monitor process events via netlink connector."""
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
        sock.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, CN_IDX_PROC)
        sock.settimeout(1.0)
        
        cn_msg = CnMsg()
        cn_msg.id[0] = CN_IDX_PROC
        cn_msg.id[1] = CN_VAL_PROC
        cn_msg.len = 4
        
        listen_cmd = struct.pack("I", PROC_CN_MCAST_LISTEN)
        
        nlhdr_len = 16 + 20 + 4
        nlhdr = struct.pack("IHHII", nlhdr_len, 3, 0, 1, 0)
        cn_hdr = struct.pack("IIHBB", CN_IDX_PROC, CN_VAL_PROC, 4, 0, 0)
        
        sock.send(nlhdr + cn_hdr + listen_cmd)
        
        while not stop_event.is_set():
            try:
                data = sock.recv(4096)
                
                if len(data) < 40:
                    continue
                
                what = struct.unpack_from("I", data, 36)[0]
                process_pid = struct.unpack_from("I", data, 44)[0]
                process_tgid = struct.unpack_from("I", data, 48)[0]
                
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                
                if what & PROC_EVENT_FORK:
                    if len(data) >= 56:
                        parent_pid = struct.unpack_from("I", data, 56)[0]
                        if target_pids is None or process_pid in target_pids or parent_pid in target_pids:
                            pname = get_process_name(process_pid)
                            print(f"[{ts}] FORK: PID {process_pid} ({pname}) spawned by PID {parent_pid}")
                
                elif what & PROC_EVENT_EXIT:
                    if len(data) >= 60:
                        exit_code = struct.unpack_from("I", data, 56)[0]
                        exit_signal = struct.unpack_from("I", data, 60)[0]
                        if target_pids is None or process_pid in target_pids:
                            pname = get_process_name(process_pid)
                            if exit_signal:
                                sig_str = format_signal(exit_signal)
                                print(f"[{ts}] SIGNAL: PID {process_pid} ({pname}) killed by {sig_str}")
                            else:
                                print(f"[{ts}] EXIT: PID {process_pid} ({pname}) exited with code {exit_code}")
                
                elif what & PROC_EVENT_EXEC:
                    if target_pids is None or process_pid in target_pids:
                        pname = get_process_name(process_pid)
                        print(f"[{ts}] EXEC: PID {process_pid} executed new program ({pname})")
                        
            except socket.timeout:
                continue
            except Exception as e:
                time.sleep(0.1)
        
        sock.close()
        
    except (PermissionError, OSError) as e:
        print(f"Netlink connector unavailable: {e}", file=sys.stderr)
        return False
    
    return True


def trace_kill_calls(stop_event, target_pids=None):
    """Monitor kill() system calls by watching /proc."""
    last_signal_state = {}
    
    while not stop_event.is_set():
        try:
            for pid_dir in os.listdir("/proc"):
                if not pid_dir.isdigit():
                    continue
                
                pid = int(pid_dir)
                if target_pids and pid not in target_pids:
                    continue
                
                status_path = f"/proc/{pid}/status"
                try:
                    with open(status_path, "r") as f:
                        for line in f:
                            if line.startswith("SigPnd:"):
                                pending = line.split()[1]
                                if pending != "0000000000000000":
                                    if pid not in last_signal_state or last_signal_state[pid] != pending:
                                        last_signal_state[pid] = pending
                                        pending_int = int(pending, 16)
                                        for sig_num in range(1, 65):
                                            if pending_int & (1 << (sig_num - 1)):
                                                pname = get_process_name(pid)
                                                print_signal_event(sig_num, pid, action="PENDING")
                                break
                except (FileNotFoundError, PermissionError):
                    if pid in last_signal_state:
                        del last_signal_state[pid]
                    continue
                    
        except Exception as e:
            pass
        
        time.sleep(0.3)


def main():
    parser = argparse.ArgumentParser(
        description="Trace Unix signals sent to processes in real time",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                      # Monitor all processes
  %(prog)s -p 1234              # Monitor specific PID
  %(prog)s -p 1234 -p 5678      # Monitor multiple PIDs
  %(prog)s --no-connector       # Disable netlink connector
        """
    )
    
    parser.add_argument("-p", "--pid", action="append", type=int,
                        help="Target process ID(s) to monitor")
    parser.add_argument("--no-connector", action="store_true",
                        help="Disable netlink connector monitoring")
    parser.add_argument("--no-proc", action="store_true",
                        help="Disable /proc monitoring")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable verbose output")
    
    args = parser.parse_args()
    
    target_pids = set(args.pid) if args.pid else None
    
    if target_pids:
        print(f"Monitoring signals for PID(s): {', '.join(map(str, target_pids))}")
    else:
        print("Monitoring all processes for signal activity")
    
    print("Press Ctrl+C to stop tracing\n")
    
    stop_event = threading.Event()
    threads = []
    
    if not args.no_connector:
        connector_thread = threading.Thread(
            target=monitor_netlink_connector,
            args=(stop_event, target_pids),
            daemon=True
        )
        connector_thread.start()
        threads.append(connector_thread)
    
    if not args.no_proc:
        proc_thread = threading.Thread(
            target=monitor_proc_signals,
            args=(stop_event, target_pids),
            daemon=True
        )
        proc_thread.start()
        threads.append(proc_thread)
        
        kill_thread = threading.Thread(
            target=trace_kill_calls,
            args=(stop_event, target_pids),
            daemon=True
        )
        kill_thread.start()
        threads.append(kill_thread)
    
    try:
        while all(t.is_alive() for t in threads):
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping signal tracer...")
        stop_event.set()
        
        for t in threads:
            t.join(timeout=2.0)
        
        print("Tracing stopped.")


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Warning: Running without root privileges. Some features may be limited.", file=sys.stderr)
    
    main()
