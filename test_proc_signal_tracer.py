#!/usr/bin/env python3
"""Unit tests for proc-signal-tracer signal parsing functionality."""

import unittest
import os
import tempfile
import shutil
from unittest.mock import patch, mock_open
from datetime import datetime

from proc_signal_tracer import (
    format_signal,
    get_process_name,
    get_process_cmdline,
    print_signal_event,
    SIGNAL_NAMES,
)


class TestSignalNames(unittest.TestCase):
    """Tests for SIGNAL_NAMES dictionary completeness."""

    def test_signal_names_contains_standard_signals(self):
        """Verify all standard POSIX signals are defined."""
        standard_signals = {
            1: "SIGHUP",
            2: "SIGINT",
            3: "SIGQUIT",
            4: "SIGILL",
            5: "SIGTRAP",
            6: "SIGABRT",
            7: "SIGBUS",
            8: "SIGFPE",
            9: "SIGKILL",
            10: "SIGUSR1",
            11: "SIGSEGV",
            12: "SIGUSR2",
            13: "SIGPIPE",
            14: "SIGALRM",
            15: "SIGTERM",
        }
        for sig_num, sig_name in standard_signals.items():
            self.assertIn(sig_num, SIGNAL_NAMES)
            self.assertEqual(SIGNAL_NAMES[sig_num], sig_name)

    def test_signal_names_contains_rtmin(self):
        """Verify SIGRTMIN is defined."""
        self.assertIn(34, SIGNAL_NAMES)
        self.assertEqual(SIGNAL_NAMES[34], "SIGRTMIN")


class TestFormatSignal(unittest.TestCase):
    """Tests for format_signal function."""

    def test_format_signal_zero_returns_exit(self):
        """Signal 0 should return 'EXIT'."""
        self.assertEqual(format_signal(0), "EXIT")

    def test_format_signal_standard_signals(self):
        """Test formatting of standard signals."""
        self.assertEqual(format_signal(9), "SIGKILL")
        self.assertEqual(format_signal(15), "SIGTERM")
        self.assertEqual(format_signal(2), "SIGINT")
        self.assertEqual(format_signal(1), "SIGHUP")

    def test_format_signal_unknown_signal(self):
        """Unknown signals should return formatted number."""
        self.assertEqual(format_signal(99), "SIG99")
        self.assertEqual(format_signal(128), "SIG128")

    def test_format_signal_edge_cases(self):
        """Test edge cases for signal formatting."""
        self.assertEqual(format_signal(-1), "SIG-1")
        self.assertEqual(format_signal(32), "SIG32")


class TestGetProcessName(unittest.TestCase):
    """Tests for get_process_name function."""

    def setUp(self):
        """Create temporary proc-like directory structure."""
        self.test_dir = tempfile.mkdtemp()
        self.proc_dir = os.path.join(self.test_dir, "proc")
        os.makedirs(self.proc_dir)

    def tearDown(self):
        """Clean up temporary directory."""
        shutil.rmtree(self.test_dir)

    def test_get_process_name_existing(self):
        """Test reading process name from existing /proc/[pid]/comm."""
        pid = 1234
        pid_dir = os.path.join(self.proc_dir, str(pid))
        os.makedirs(pid_dir)
        comm_file = os.path.join(pid_dir, "comm")
        with open(comm_file, "w") as f:
            f.write("test_process\n")

        with patch("proc_signal_tracer.open", mock_open(read_data="test_process\n")):
            result = get_process_name(pid)
            self.assertEqual(result, "test_process")

    def test_get_process_name_stripped(self):
        """Test that trailing newlines are stripped."""
        pid = 5678
        with patch("proc_signal_tracer.open", mock_open(read_data="bash\n")):
            result = get_process_name(pid)
            self.assertEqual(result, "bash")

    def test_get_process_name_file_not_found(self):
        """Test handling of non-existent process."""
        pid = 99999
        with patch("proc_signal_tracer.open", side_effect=FileNotFoundError):
            result = get_process_name(pid)
            self.assertEqual(result, "<unknown>")

    def test_get_process_name_permission_error(self):
        """Test handling of permission denied."""
        pid = 1
        with patch("proc_signal_tracer.open", side_effect=PermissionError):
            result = get_process_name(pid)
            self.assertEqual(result, "<unknown>")


class TestGetProcessCmdline(unittest.TestCase):
    """Tests for get_process_cmdline function."""

    def setUp(self):
        """Create temporary proc-like directory structure."""
        self.test_dir = tempfile.mkdtemp()
        self.proc_dir = os.path.join(self.test_dir, "proc")
        os.makedirs(self.proc_dir)

    def tearDown(self):
        """Clean up temporary directory."""
        shutil.rmtree(self.test_dir)

    def test_get_process_cmdline_normal(self):
        """Test reading normal command line."""
        pid = 1234
        cmdline_data = "python3\x00script.py\x00--arg1\x00--arg2"
        with patch("proc_signal_tracer.open", mock_open(read_data=cmdline_data)):
            result = get_process_cmdline(pid)
            self.assertEqual(result, "python3 script.py --arg1 --arg2")

    def test_get_process_cmdline_truncated_long(self):
        """Test that long command lines are truncated to 60 chars + ellipsis."""
        pid = 5678
        long_cmdline = "python3 " + "a" * 100 + " script.py"
        with patch("proc_signal_tracer.open", mock_open(read_data=long_cmdline)):
            result = get_process_cmdline(pid)
            self.assertLessEqual(len(result), 63)
            self.assertTrue(result.endswith("..."))

    def test_get_process_cmdline_short(self):
        """Test short command line is not truncated."""
        pid = 9012
        short_cmdline = "bash"
        with patch("proc_signal_tracer.open", mock_open(read_data=short_cmdline)):
            result = get_process_cmdline(pid)
            self.assertEqual(result, "bash")

    def test_get_process_cmdline_file_not_found(self):
        """Test handling of non-existent process."""
        pid = 99999
        with patch("proc_signal_tracer.open", side_effect=FileNotFoundError):
            result = get_process_cmdline(pid)
            self.assertEqual(result, "")

    def test_get_process_cmdline_permission_error(self):
        """Test handling of permission denied."""
        pid = 1
        with patch("proc_signal_tracer.open", side_effect=PermissionError):
            result = get_process_cmdline(pid)
            self.assertEqual(result, "")

    def test_get_process_cmdline_null_bytes(self):
        """Test that null bytes are converted to spaces."""
        pid = 3456
        cmdline_with_nulls = "vim\x00file.txt\x00-s"
        with patch("proc_signal_tracer.open", mock_open(read_data=cmdline_with_nulls)):
            result = get_process_cmdline(pid)
            self.assertEqual(result, "vim file.txt -s")


class TestPrintSignalEvent(unittest.TestCase):
    """Tests for print_signal_event function."""

    @patch("proc_signal_tracer.get_process_name")
    @patch("proc_signal_tracer.get_process_cmdline")
    @patch("proc_signal_tracer.datetime")
    def test_print_signal_event_with_source(self, mock_datetime, mock_cmdline, mock_name):
        """Test printing signal event with source PID."""
        mock_datetime.now.return_value.strftime.return_value = "2026-03-29 14:00:00"
        mock_name.side_effect = lambda pid: "target_proc" if pid == 1234 else "source_proc"
        mock_cmdline.return_value = ""

        with patch("builtins.print") as mock_print:
            print_signal_event(9, 1234, source_pid=5678, action="SENT")
            mock_print.assert_called_once()
            call_args = mock_print.call_args[0][0]
            self.assertIn("SIGKILL", call_args)
            self.assertIn("PID 1234", call_args)
            self.assertIn("PID 5678", call_args)
            self.assertIn("SENT", call_args)

    @patch("proc_signal_tracer.get_process_name")
    @patch("proc_signal_tracer.get_process_cmdline")
    @patch("proc_signal_tracer.datetime")
    def test_print_signal_event_without_source(self, mock_datetime, mock_cmdline, mock_name):
        """Test printing signal event without source PID."""
        mock_datetime.now.return_value.strftime.return_value = "2026-03-29 14:00:00"
        mock_name.return_value = "target_proc"
        mock_cmdline.return_value = "python3 app.py"

        with patch("builtins.print") as mock_print:
            print_signal_event(15, 1234, action="PENDING")
            mock_print.assert_called_once()
            call_args = mock_print.call_args[0][0]
            self.assertIn("SIGTERM", call_args)
            self.assertIn("PID 1234", call_args)
            self.assertIn("PENDING", call_args)

    @patch("proc_signal_tracer.get_process_name")
    @patch("proc_signal_tracer.get_process_cmdline")
    @patch("proc_signal_tracer.datetime")
    def test_print_signal_event_exit(self, mock_datetime, mock_cmdline, mock_name):
        """Test printing EXIT signal (signal 0)."""
        mock_datetime.now.return_value.strftime.return_value = "2026-03-29 14:00:00"
        mock_name.return_value = "myapp"
        mock_cmdline.return_value = ""

        with patch("builtins.print") as mock_print:
            print_signal_event(0, 9999, action="EXIT")
            mock_print.assert_called_once()
            call_args = mock_print.call_args[0][0]
            self.assertIn("EXIT", call_args)


class TestSignalParsingIntegration(unittest.TestCase):
    """Integration tests for signal parsing workflow."""

    def test_format_all_defined_signals(self):
        """Test that all signals in SIGNAL_NAMES can be formatted."""
        for sig_num, sig_name in SIGNAL_NAMES.items():
            result = format_signal(sig_num)
            self.assertEqual(result, sig_name)

    def test_signal_name_roundtrip(self):
        """Test signal number to name and back consistency."""
        for sig_num in range(1, 35):
            formatted = format_signal(sig_num)
            if sig_num in SIGNAL_NAMES:
                self.assertEqual(formatted, SIGNAL_NAMES[sig_num])


if __name__ == "__main__":
    unittest.main()
