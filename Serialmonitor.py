import serial
import serial.tools.list_ports
import threading
import time
import os
import re
from datetime import datetime
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import tkinter as tk
from tkinter import scrolledtext, simpledialog, messagebox, filedialog, ttk
import pandas as pd
import numpy as np
import json
import openai
from bs4 import BeautifulSoup
import markdown
from collections import defaultdict, Counter
import subprocess
import tempfile
import pyshark
from threading import Lock, Thread
import psutil
import platform
import webbrowser
from PIL import Image, ImageTk
import requests
import wikipedia
import wolframalpha
import logging
from typing import Dict, Any, Optional, List, Callable
from urllib.parse import quote
from queue import Queue, Empty
from concurrent.futures import ThreadPoolExecutor
from sentence_transformers import SentenceTransformer
from scapy.all import Ether, IP, TCP, UDP, ICMP, wrpcap, rdpcap
import google.generativeai as genai  # Gemini API
import shutil

# ==============================================
# CONFIGURATION AND INITIALIZATION
# ==============================================

# Set up directories
script_dir = os.path.dirname(os.path.abspath(__file__))
os.makedirs(os.path.join(script_dir, "logs"), exist_ok=True)
os.makedirs(os.path.join(script_dir, "reports"), exist_ok=True)
os.makedirs(os.path.join(script_dir, "chatbot_knowledge"), exist_ok=True)

model = genai.GenerativeModel("gemini-1.5-pro")
chat = model.start_chat()

# Default API keys structure
DEFAULT_API_KEYS = {
    "gemini": "",
    "google": "",
    "google_cse": ""
}

# Global flag for stopping threads
stop_thread = False

# Load API keys
def load_api_keys():
    api_keys = DEFAULT_API_KEYS.copy()
    try:
        api_key_path = os.path.join(script_dir, 'api_keys.json')
        with open(api_key_path, 'r') as f:
            json_keys = json.load(f)
            for key in api_keys:
                if key in json_keys:
                    api_keys[key] = json_keys[key]
    except (FileNotFoundError, json.JSONDecodeError):
        pass
    return api_keys

api_keys = load_api_keys()

# Configure Gemini
if api_keys.get("gemini"):
    genai.configure(api_key=api_keys["gemini"])
else:
    logging.warning("Gemini API key not found in api_keys.json")

# ==============================================
# ANIMATED WIDGETS
# ==============================================

class AnimatedLabel(tk.Label):
    """Label with animated dots to show activity"""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._dots = 0
        self._animation_id = None
        self._animating = False
        
    def start_animation(self):
        if not self._animating:
            self._animating = True
            self._animate()
            
    def stop_animation(self):
        self._animating = False
        if self._animation_id:
            self.after_cancel(self._animation_id)
            self._animation_id = None
        self.config(text="")
        
    def _animate(self):
        if not self._animating:
            return
            
        self._dots = (self._dots + 1) % 4
        self.config(text="Thinking" + "." * self._dots)
        self._animation_id = self.after(500, self._animate)

# ==============================================
# NETWORK ANALYSIS COMPONENTS
# ==============================================

class WiresharkIntegration:
    """Handles pcap generation and launching/stopping tshark for live capture."""

    def __init__(self, interface=None, logger_queue: Queue = None):
        self.interface = interface or self._get_default_interface()
        self.capture_process = None
        self.capture_file = None
        self.logger_queue = logger_queue or Queue()

    def _log(self, msg):
        t = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            self.logger_queue.put(f"[{t}] {msg}")
        except Exception:
            print(f"[{t}] {msg}")

    def _get_default_interface(self):
        """Try to get a sensible default interface; fall back to None."""
        try:
            for name, stats in psutil.net_if_stats().items():
                if stats.isup and not name.lower().startswith("lo"):
                    return name
        except Exception:
            pass
        return None

    def generate_dummy_pcap(self, file_path=None, packets=100):
        """Generate a dummy PCAP with simple TCP/UDP/ICMP traffic using scapy."""
        if file_path is None:
            file_path = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False).name

        pkts = []
        # create a variety of packets between a few fake hosts and ports
        srcs = ["10.0.0.1", "10.0.0.2", "192.168.1.10"]
        dsts = ["10.0.0.5", "192.168.1.1", "8.8.8.8"]
        for i in range(packets):
            s = srcs[i % len(srcs)]
            d = dsts[i % len(dsts)]
            if i % 5 == 0:
                pkt = Ether() / IP(src=s, dst=d, ttl=64) / ICMP()
            elif i % 3 == 0:
                pkt = Ether() / IP(src=s, dst=d) / UDP(sport=1024 + (i % 1000), dport=53)
            else:
                pkt = Ether() / IP(src=s, dst=d) / TCP(sport=2000 + (i % 1000), dport=80, flags="PA")
            pkts.append(pkt)

        wrpcap(file_path, pkts)
        self._log(f"Dummy PCAP written: {file_path} ({len(pkts)} packets)")
        return file_path

    def start_tshark_capture(self, out_file=None, capture_filter=None):
        """Start tshark capture in background. Returns True on success."""
        tshark_path = shutil.which("tshark")
        if not tshark_path:
            self._log("tshark not found in PATH. Live capture unavailable.")
            return False

        if out_file is None:
            out_file = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False).name

        args = [tshark_path, "-i", self.interface] if self.interface else [tshark_path, "-i", "any"]
        args += ["-w", out_file, "-q"]
        if capture_filter:
            args += ["-f", capture_filter]

        try:
            # Start detached process and keep pipes to capture stderr if needed
            self.capture_file = out_file
            self.capture_process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self._log(f"Started tshark on interface '{self.interface or 'any'}', writing to {out_file}")
            # Start a thread to read stderr to log issues
            threading.Thread(target=self._drain_tshark_stderr, daemon=True).start()
            return True
        except Exception as e:
            self._log(f"Failed to start tshark: {e}")
            self.capture_process = None
            return False

    def _drain_tshark_stderr(self):
        if not self.capture_process:
            return
        try:
            for line in self.capture_process.stderr:
                if line.strip():
                    self._log(f"tshark: {line.strip()}")
        except Exception:
            pass

    def stop_tshark_capture(self):
        """Stop tshark if running; return path to pcap or None."""
        if self.capture_process:
            self._log("Stopping tshark capture...")
            try:
                self.capture_process.terminate()
                self.capture_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.capture_process.kill()
            except Exception as e:
                self._log(f"Error stopping tshark: {e}")
            path = self.capture_file
            self.capture_process = None
            self.capture_file = None
            self._log(f"tshark stopped. pcap: {path}")
            return path
        else:
            self._log("No tshark process to stop.")
            return None

class SimpleAnalyzer:
    """Simple packet analyzer using scapy.rdpcap (works offline)."""

    def __init__(self, logger_queue: Queue = None):
        self.logger_queue = logger_queue or Queue()
        self._log("SimpleAnalyzer initialized")

    def _log(self, msg):
        t = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            self.logger_queue.put(f"[{t}] {msg}")
        except Exception:
            print(f"[{t}] {msg}")

    def analyze(self, pcap_path, max_packets=None):
        """Analyze a given pcap file and return analysis dict."""
        if not os.path.exists(pcap_path):
            self._log(f"PCAP not found: {pcap_path}")
            return None

        try:
            pkts = rdpcap(pcap_path)
        except Exception as e:
            self._log(f"Failed to read pcap: {e}")
            return None

        if max_packets:
            pkts = pkts[:max_packets]

        proto_counts = Counter()
        timeline = []
        conversations = defaultdict(int)
        suspicious = []

        for p in pkts:
            proto = "Unknown"
            if p.haslayer(TCP):
                proto = "TCP"
            elif p.haslayer(UDP):
                proto = "UDP"
            elif p.haslayer(ICMP):
                proto = "ICMP"
            proto_counts[proto] += 1

            # timestamp - Scapy may have time attribute
            ts = getattr(p, 'time', time.time())
            timeline.append({"time": ts, "protocol": proto, "length": len(p)})

            # conversations if IP present
            if p.haslayer(IP):
                ipsrc = p[IP].src
                ipdst = p[IP].dst
                key = tuple(sorted((ipsrc, ipdst)))
                conversations[key] += 1

                # suspicious checks (simple)
                try:
                    ttl = int(p[IP].ttl)
                    if ttl < 10:
                        suspicious.append({"time": ts, "protocol": proto, "info": f"Low TTL {ttl} {ipsrc}->{ipdst}"})
                except Exception:
                    pass

            # Basic suspicious tcp flags: SYN flood-ish (lots of SYN, no ACK)
            if p.haslayer(TCP):
                flags = p[TCP].flags
                # scapy represents flags as int or flag string; check SYN only
                if flags == 0x02:  # just SYN
                    suspicious.append({"time": ts, "protocol": "TCP", "info": f"SYN-only {p.summary()}"})

        analysis = {
            "packet_count": len(pkts),
            "protocols": dict(proto_counts),
            "timeline": timeline,
            "conversations": dict(conversations),
            "suspicious": suspicious
        }
        self._log(f"Analyzed {len(pkts)} packets: protocols={dict(proto_counts)} suspicious={len(suspicious)}")
        return analysis

class DummyChatbot:
    """
    Minimal wrapper exposing a 'network_analyzer' attribute as the UI expects.
    Provides start_capture, stop_capture, analyze_capture using the classes above.
    """

    def __init__(self, logger_queue: Queue):
        self.logger_queue = logger_queue
        self.wireshark = WiresharkIntegration(logger_queue=logger_queue)
        self.analyzer = SimpleAnalyzer(logger_queue=logger_queue)

        # Expose same property name used by UI
        self.network_analyzer = self

        # internal capture meta
        self.capture_file = None
        self.interface = self.wireshark.interface

    def start_capture(self, filters=None):
        """Start capture via tshark (filters is a list of BPF expressions)."""
        capture_filter = None
        if filters:
            # join with ' or ' to form a BPF filter that tshark understands
            if isinstance(filters, (list, tuple)):
                capture_filter = " or ".join(filters)
            else:
                capture_filter = str(filters)

        out_file = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False).name
        ok = self.wireshark.start_tshark_capture(out_file=out_file, capture_filter=capture_filter)
        if ok:
            self.capture_file = out_file
            self.interface = self.wireshark.interface
        return ok

    def stop_capture(self):
        p = self.wireshark.stop_tshark_capture()
        # If p is None but capture_file exists, return that
        if not p and self.capture_file and os.path.exists(self.capture_file):
            p = self.capture_file
        return p

    def analyze_capture(self, pcap_path):
        return self.analyzer.analyze(pcap_path)

class NetworkAnalysisTab(ttk.Frame):
    """Tab for network packet capture and analysis"""

    def __init__(self, master, chatbot: DummyChatbot, *args, **kwargs):
        super().__init__(master, *args, **kwargs)
        self.chatbot = chatbot
        self.stop_monitoring = False
        self.charles_monitor_thread = None
        self.analyzer = chatbot.analyzer
        self.wireshark = chatbot.wireshark
        self.stop_ping = threading.Event()
        self.target_ip = None

        self.create_widgets()
        self.start_charles_monitor()
        # start a small thread to consume logs from the queue
        self.log_consumer_thread = threading.Thread(target=self._consume_logs, daemon=True)
        self.log_consumer_thread.start()

    def create_widgets(self):
        """Create all widgets for network analysis"""
        # Controls
        control_frame = ttk.LabelFrame(self, text="Packet Capture Controls", padding=10)
        control_frame.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(control_frame, text="Start Capture", command=self.start_capture).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Stop & Analyze", command=self.stop_and_analyze).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Open in Wireshark", command=self.open_in_wireshark).pack(side=tk.RIGHT, padx=5)

        # Filter Entry
        filter_frame = ttk.LabelFrame(self, text="Capture Filters", padding=10)
        filter_frame.pack(fill=tk.X, padx=5, pady=5)

        self.filter_var = tk.StringVar()
        ttk.Entry(filter_frame, textvariable=self.filter_var).pack(fill=tk.X)
        ttk.Label(filter_frame, text="Example: tcp port 80, icmp").pack()

        # Analysis Text (main)
        self.analysis_text = scrolledtext.ScrolledText(self, wrap=tk.WORD, font=('Consolas', 10), height=10)
        self.analysis_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Chart
        self.figure = plt.Figure(figsize=(6, 3), dpi=100)
        self.ax = self.figure.add_subplot(111)
        self.canvas = FigureCanvasTkAgg(self.figure, master=self)
        self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        # --- IP Ping Configuration ---
        ping_frame = ttk.LabelFrame(self, text="Ping Monitor (Every 1s)")
        ping_frame.pack(fill=tk.X, padx=5, pady=5)

        self.ping_ip_var = tk.StringVar()
        ttk.Label(ping_frame, text="IP Address:").pack(side=tk.LEFT, padx=5)
        self.ping_entry = ttk.Entry(ping_frame, textvariable=self.ping_ip_var, width=20)
        self.ping_entry.pack(side=tk.LEFT, padx=5)

        ttk.Button(ping_frame, text="Start", command=self._start_ping).pack(side=tk.LEFT, padx=5)
        ttk.Button(ping_frame, text="Stop", command=self._stop_ping).pack(side=tk.LEFT, padx=5)

        # --- PCAP Controls ---
        pcap_frame = ttk.LabelFrame(self, text="PCAP Capture / Analysis")
        pcap_frame.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(pcap_frame, text="Generate Dummy PCAP", command=self._generate_dummy).pack(side=tk.LEFT, padx=5)
        ttk.Button(pcap_frame, text="Upload PCAP", command=self._upload_pcap).pack(side=tk.LEFT, padx=5)

        # --- Log Output ---
        self.log_text = scrolledtext.ScrolledText(self, wrap=tk.WORD, height=10)
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Network Log Capture
        self.create_network_log_widgets()

    def create_network_log_widgets(self):
        """Add network log capture controls"""
        log_frame = ttk.LabelFrame(self, text="Network Log Capture", padding=10)
        log_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.net_log_var = tk.BooleanVar()
        ttk.Checkbutton(log_frame, text="Enable Network Logging", variable=self.net_log_var,
                       command=self.toggle_network_logging).pack(side=tk.LEFT, padx=5)
        
        self.log_interval_var = tk.StringVar(value="60")
        ttk.Label(log_frame, text="Log Interval (s):").pack(side=tk.LEFT, padx=5)
        ttk.Entry(log_frame, textvariable=self.log_interval_var, width=5).pack(side=tk.LEFT, padx=5)
        
        # Log storage directory
        self.log_dir = os.path.join(script_dir, "network_logs")
        os.makedirs(self.log_dir, exist_ok=True)

    def toggle_network_logging(self):
        """Toggle network packet logging"""
        if self.net_log_var.get():
            try:
                interval = int(self.log_interval_var.get())
                if interval < 1:
                    raise ValueError
                self.start_network_logging(interval)
            except ValueError:
                messagebox.showerror("Error", "Please enter a valid positive number for interval")
                self.net_log_var.set(False)
        else:
            self.stop_network_logging()
            
    def start_network_logging(self, interval):
        """Start periodic network log capture"""
        self._log("Starting network logging...")
        self.net_log_thread = threading.Thread(
            target=self._network_log_loop,
            args=(interval,),
            daemon=True
        )
        self.net_log_thread.start()
        
    def stop_network_logging(self):
        """Stop network log capture"""
        self._log("Stopping network logging...")
        if hasattr(self, 'net_log_thread') and self.net_log_thread.is_alive():
            self.net_log_thread.join(timeout=1)
            
    def _network_log_loop(self, interval):
        """Background thread for network logging"""
        while self.net_log_var.get():
            start_time = time.time()
            self._capture_network_logs()
            
            # Sleep for remaining interval time
            elapsed = time.time() - start_time
            sleep_time = max(0, interval - elapsed)
            time.sleep(sleep_time)
            
    def _capture_network_logs(self):
        """Capture and save network logs"""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        filename = os.path.join(self.log_dir, f"netlog_{timestamp}.pcap")
        
        try:
            # Capture for 5 seconds
            self.chatbot.network_analyzer.start_capture()
            time.sleep(5)
            pcap_file = self.chatbot.network_analyzer.stop_capture()
            
            if pcap_file and os.path.exists(pcap_file):
                shutil.move(pcap_file, filename)
                self._log(f"Saved network log: {filename}")
                
                # Also save a text summary
                analysis = self.chatbot.network_analyzer.analyze_capture(filename)
                if analysis:
                    txt_file = filename.replace('.pcap', '.txt')
                    with open(txt_file, 'w') as f:
                        f.write(f"Network Log Analysis - {timestamp}\n\n")
                        f.write(f"Total packets: {analysis['packet_count']}\n")
                        f.write("Protocol distribution:\n")
                        for proto, count in analysis['protocols'].items():
                            f.write(f"- {proto}: {count}\n")
                            
                        if analysis['suspicious']:
                            f.write("\nSuspicious packets:\n")
                            for item in analysis['suspicious']:
                                f.write(f"- {item}\n")
                                
                    self._log(f"Saved analysis: {txt_file}")
                    
        except Exception as e:
            self._log(f"Network capture error: {str(e)}")

    def _consume_logs(self):
        """Consume messages placed into chatbot.logger_queue and display them."""
        q = self.chatbot.logger_queue
        while True:
            try:
                msg = q.get(timeout=0.5)
            except Empty:
                # loop continues, thread stays alive
                if getattr(self, "stop_monitoring", False):
                    break
                continue
            # Put into log widget in the main thread
            self.after(0, lambda m=msg: self._log(m))

    def _log(self, msg):
        self.log_text.insert(tk.END, f"{datetime.now().strftime('%H:%M:%S')} - {msg}\n")
        self.log_text.see(tk.END)

    def _generate_dummy(self):
        path = self.wireshark.generate_dummy_pcap()
        self._log(f"Dummy PCAP generated: {path}")
        self._analyze_and_show(path)

    def _upload_pcap(self):
        fpath = filedialog.askopenfilename(filetypes=[("PCAP Files", "*.pcap")])
        if fpath:
            self._log(f"PCAP loaded: {fpath}")
            self._analyze_and_show(fpath)

    def _analyze_and_show(self, path):
        analysis = self.analyzer.analyze(path)
        if analysis:
            self._log(f"Packets: {analysis['packet_count']} | Protocols: {analysis['protocols']}")
            self._display_analysis(analysis)

    def _start_ping(self):
        ip = self.ping_ip_var.get().strip()
        if not ip:
            messagebox.showerror("Error", "Enter an IP address to ping")
            return
        self.stop_ping.clear()
        threading.Thread(target=self._ping_loop, args=(ip,), daemon=True).start()
        self._log(f"Started pinging {ip} every second")

    def _stop_ping(self):
        self.stop_ping.set()
        self._log("Ping stopped")

    def _ping_loop(self, ip):
        cmd_template = ["ping", "-n", "1", ip] if platform.system() == "Windows" else ["ping", "-c", "1", ip]
        while not self.stop_ping.is_set():
            try:
                result = subprocess.run(cmd_template, capture_output=True, text=True, timeout=3)
                out = result.stdout.strip().replace("\n", " | ")
                self._log(out if out else result.stderr.strip())
            except Exception as e:
                self._log(f"Ping error: {e}")
            time.sleep(1)

    def start_capture(self):
        """Start packet capture"""
        filters = self._get_filters()
        success = self.chatbot.network_analyzer.start_capture(filters)
        if success:
            self._log(f"🚀 Started capture on interface {self.chatbot.network_analyzer.interface}")
        else:
            self._log("❌ Failed to start capture")

    def stop_and_analyze(self):
        """Stop capture and analyze results"""
        capture_file = self.chatbot.network_analyzer.stop_capture()
        if capture_file:
            self._log(f"⏹️ Capture stopped. File saved to: {capture_file}")
            result = self.chatbot.network_analyzer.analyze_capture(capture_file)
            if result:
                self._display_analysis(result)
            else:
                self._log("❌ Failed to analyze capture")
        else:
            self._log("ℹ️ No active capture to stop")

    def open_in_wireshark(self):
        """Open capture in Wireshark"""
        file = self.chatbot.network_analyzer.capture_file
        if not file or not os.path.exists(file):
            messagebox.showwarning("No Capture", "No capture file available to open.")
            return

        try:
            if platform.system() == "Windows":
                os.startfile(file)
            else:
                subprocess.Popen(["wireshark", file])
        except Exception as e:
            messagebox.showerror("Error", f"Could not open Wireshark: {e}")

    def _get_filters(self):
        """Get filters from input field"""
        raw = self.filter_var.get().strip()
        return [f.strip() for f in raw.split(',')] if raw else []

    def _display_analysis(self, analysis):
        """Display analysis results"""
        self.analysis_text.insert(tk.END, "📊 Analysis Results:\n")
        self.analysis_text.insert(tk.END, f"- Total Packets: {analysis['packet_count']}\n")
        protos = analysis.get('protocols', {})
        self.analysis_text.insert(tk.END, f"- Protocols: {', '.join(protos.keys())}\n")
        if analysis.get("suspicious"):
            self.analysis_text.insert(tk.END, f"- ⚠️ Suspicious Packets: {len(analysis['suspicious'])}\n")
        self.analysis_text.see(tk.END)
        self._update_protocol_chart(protos)

    def _update_protocol_chart(self, protocols):
        """Update protocol distribution chart"""
        self.ax.clear()

        if not protocols:
            self.ax.text(0.5, 0.5, "No protocol data", ha="center", va="center")
            self.canvas.draw()
            return

        items = sorted(protocols.items(), key=lambda x: x[1], reverse=True)
        names, counts = zip(*items)

        # simple bar chart
        bars = self.ax.bar(names, counts)
        self.ax.set_title("Protocol Distribution")
        self.ax.set_xlabel("Protocol")
        self.ax.set_ylabel("Packets")

        if len(names) > 5:
            self.ax.set_xticklabels(names, rotation=45, ha='right')

        for bar in bars:
            height = bar.get_height()
            self.ax.text(bar.get_x() + bar.get_width() / 2., height, f'{int(height)}', ha='center', va='bottom')

        self.canvas.draw()

    # Charles Proxy Monitoring
    def start_charles_monitor(self):
        """Start monitoring for Charles Proxy"""
        if not self.charles_monitor_thread or not self.charles_monitor_thread.is_alive():
            self.charles_monitor_thread = threading.Thread(target=self._monitor_charles, daemon=True)
            self.charles_monitor_thread.start()

    def _monitor_charles(self):
        """Monitor for Charles Proxy activity"""
        while not self.stop_monitoring:
            try:
                if self._is_charles_running() and not self._is_wireshark_running():
                    self.after(0, self.launch_wireshark_for_charles)
            except Exception:
                pass
            time.sleep(5)

    def _is_charles_running(self):
        """Check if Charles Proxy is running"""
        for proc in psutil.process_iter(['name']):
            nm = proc.info.get('name') or ""
            if 'charles' in nm.lower():
                return True
        return False

    def _is_wireshark_running(self):
        """Check if Wireshark is running"""
        for proc in psutil.process_iter(['name']):
            nm = proc.info.get('name') or ""
            if 'wireshark' in nm.lower():
                return True
        return False

    def launch_wireshark_for_charles(self):
        """Launch Wireshark configured for Charles Proxy"""
        try:
            interface = self.chatbot.network_analyzer.interface
            filters = "tcp port 8888 or tcp port 8889"
            self.chatbot.network_analyzer.start_capture([filters])
            self._log(f"🔍 Wireshark launched for Charles Proxy on {interface}")
        except Exception as e:
            self._log(f"❌ Failed to launch for Charles Proxy: {e}")

    def on_close(self):
        """Clean up on tab close"""
        self.stop_monitoring = True
        self.stop_ping.set()
        try:
            if self.charles_monitor_thread and self.charles_monitor_thread.is_alive():
                self.charles_monitor_thread.join(timeout=1)
        except Exception:
            pass


# ==============================================
# ENHANCED CHATBOT
# ==============================================

OFFLINE_KB = {
    "esp32 wifi disconnect": "Common causes: weak signal, wrong Wi-Fi credentials, power supply instability. Solutions: use a stable 3.3V source, check antenna, and set Wi-Fi reconnect logic in firmware.",
    "esp32 wifi not connecting": "Check SSID/password, ensure router is online, reduce channel interference, and try static IP assignment.",
    "esp32 wifi slow speed": "Reduce interference, avoid 2.4GHz congestion, update firmware, and disable debug logging during high data transfer.",
    "esp32 wifi drops after sleep": "Enable Wi-Fi persistence in firmware and reinitialize connection after waking from deep sleep.",
    "esp32 wifi auth fail": "Verify WPA/WPA2 security settings match router configuration and update firmware to latest IDF version.",
    "esp32 mqtt not connecting": "Check broker IP/port, network connectivity, and MQTT credentials. Ensure the broker supports the protocol version used. For TLS, verify certificates are loaded correctly.",
    "mqtt connection refused": "The broker may be down, credentials are wrong, or you're connecting to the wrong port. Try ports 1883 (non-TLS) or 8883 (TLS).",
    "mqtt subscribe fail": "Ensure topic names are correct, QoS level matches broker support, and connection is active before subscribing.",
    "mqtt publish fail": "Check message payload size, topic spelling, and broker-side ACLs. Increase keepalive time if needed.",
    "mqtt disconnects after idle": "Enable keepalive pings and reduce idle timeout in broker configuration.",
    "esp32 reboot loop": "Likely caused by watchdog reset or brownout. Check power stability, disable deep sleep temporarily, and monitor serial logs for Guru Meditation errors.",
    "esp32 brownout detected": "Ensure stable 3.3V supply with sufficient current. Add decoupling capacitors near Vcc pin.",
    "esp32 overheating": "Reduce CPU frequency, ensure proper ventilation, and avoid prolonged high Wi-Fi TX power usage.",
    "esp32 high power consumption": "Disable unused peripherals, enable light sleep mode, and reduce CPU clock speed.",
    "esp8266 flash failed": "Check USB cable, install proper drivers, hold the BOOT button during flash, and ensure correct COM port.",
    "esp8266 wifi unstable": "Use quality power source, reduce interference, and update firmware.",
    "esp8266 mqtt fail": "Verify broker details, keepalive settings, and update libraries to latest version.",
    "esp32 ota update fails": "Ensure enough flash space, verify binary size, and that the OTA server is reachable. Use HTTPS for secure transfer.",
    "esp32 flash timeout": "Use a shorter cable, lower baud rate (e.g., 115200), and ensure chip is in bootloader mode.",
    "esp32 firmware corrupted": "Re-flash using esptool, erase flash before writing, and verify checksum.",
    "esp32 i2c not working": "Check SDA/SCL pin assignment, pull-up resistors, and verify slave device address.",
    "esp32 i2c bus busy": "Reset I2C peripheral in code before reinitializing.",
    "esp32 i2c data corruption": "Reduce I2C clock speed, ensure proper grounding, and use shielded cables.",
    "esp32 spi not responding": "Check MISO/MOSI/SCK/CS wiring, set correct SPI mode, and reduce clock speed if unstable.",
    "esp32 spi data mismatch": "Ensure same bit order and clock polarity on master and slave.",
    "esp32 uart garbage data": "Match baud rates between devices, disable flow control if unused.",
    "esp32 uart not receiving": "Check RX pin mapping, ensure no pin conflicts, and verify logic levels.",
    "esp32 dht22 wrong readings": "Use proper pull-up resistor on data pin, avoid long wires, and add small delay after power-up.",
    "esp32 bmp280 no data": "Check I2C/SPI wiring, verify sensor address, and ensure correct library initialization.",
    "esp32 adc inaccurate": "Calibrate ADC, use stable voltage reference, and avoid reading while Wi-Fi is active.",
    "esp32 spiffs not mounting": "Ensure correct partition table, format SPIFFS before first use.",
    "esp32 littlefs error": "Update to latest LittleFS library and verify partition configuration.",
    "esp32 bluetooth not pairing": "Ensure device visibility is enabled, delete old pairing records, and match security modes.",
    "esp32 ble connection drops": "Reduce connection interval, increase supervision timeout, and check for interference.",
    "esp32 ip not assigned": "Use static IP configuration or verify DHCP server availability.",
    "esp32 dns not resolving": "Check DNS settings, try using 8.8.8.8 or 1.1.1.1.",
    "esp32 tcp connection fail": "Verify server IP/port, check firewall rules, and ensure TCP server is running.",
    "esp32 tls handshake fail": "Check certificate validity, update time on device, and match TLS versions.",
    "mqtt tls handshake fail": "Ensure CA cert matches broker, verify hostname, and enable SNI if needed.",
    "esp32 gpio not working": "Check pin mode configuration, avoid using strapping pins for general IO.",
    "esp32 relay not switching": "Ensure GPIO provides enough current or use transistor driver circuit.",
    "esp32 buzzer no sound": "Check PWM frequency, duty cycle, and wiring polarity.",
    "esp32 timer not triggering": "Check timer group configuration, enable alarm, and match ISR signature.",
    "esp32 interrupt not firing": "Enable GPIO interrupt mode, clear interrupt flag after handling.",
    "esp32 deep sleep wake fail": "Check wake source configuration, ensure RTC pins are correct, and supply stable power.",
    "esp32 deep sleep time drift": "Calibrate RTC slow clock, use external clock for precision.",
    "esp32 lora not transmitting": "Check antenna connection, match frequency band, and ensure correct spreading factor.",
    "esp32 lora weak signal": "Use better antenna, increase TX power, and avoid interference.",
    "esp32 sd card not detected": "Check wiring, use proper SDMMC mode, and ensure FAT32 formatting.",
    "esp32 sd card read fail": "Lower SPI speed, verify file paths, and check card for damage.",
    "esp32 web server slow": "Reduce page size, disable debug logging, and use async web server library.",
    "esp32 web server not loading": "Check Wi-Fi connection, verify IP, and ensure port 80 is open.",
    "esp32 random reset": "Check watchdog settings, avoid blocking code, and monitor heap usage.",
    "esp32 memory leak": "Free unused buffers, avoid large global arrays, and use heap_caps_malloc wisely.",
    "esp32 psram not detected": "Enable PSRAM in menuconfig, check board support, and ensure proper power.",
    "esp32 not detected in arduino ide": "Check USB cable and drivers, select correct COM port, and ensure board is in bootloader mode.",
    "esp32 bluetooth not working": "Ensure BT is enabled in menuconfig or code, check firmware size, and verify BLE vs Classic BT mode.",
    "esp32 adc inaccurate": "ADC readings vary due to non-linear response; calibrate using esp_adc_cal or average multiple samples.",
    "esp32 pwm jitter": "Ensure you use hardware timers, avoid blocking code in ISR, and set appropriate resolution.",
    "esp32 gpio not responding": "Check if the pin is used for special functions or strapping; avoid pins 6-11 which are used for flash.",
    "esp32 deep sleep wakeup fail": "Check wake source configuration (timer, GPIO, touch), and ensure wake pins are RTC GPIOs.",
    "esp8266 wifi unstable": "Reduce Wi-Fi TX power, keep firmware up to date, and avoid channel congestion.",
    "esp8266 mqtt disconnects": "Check keepalive interval, broker logs, and network stability.",
    "esp8266 low memory": "Optimize code, disable unused features, and use PROGMEM for constants.",
    "mqtt retain not working": "Ensure retain flag is set when publishing; check broker configuration.",
    "mqtt qos confusion": "QoS 0 = at most once, QoS 1 = at least once, QoS 2 = exactly once. Choose based on reliability needs.",
    "esp32 sd card not mounting": "Check CS pin configuration, format card to FAT32, and use proper voltage translation.",
    "esp32 spiffs full": "Use LittleFS instead of SPIFFS, and reduce unused files to free space.",
    "esp32 http request fails": "Check URL, TLS certificate, and ensure enough heap for HTTPClient.",
    "esp32 low heap warning": "Track heap usage, free unused buffers, and avoid large static allocations.",
    "esp8266 watchdog reset": "Avoid long blocking loops; feed the watchdog regularly.",
    "esp8266 upload timeout": "Use lower upload speed (e.g., 115200), and ensure stable USB connection.",
    "esp32 i2c not detecting device": "Check SDA/SCL wiring, pull-up resistors, and scan bus with example code.",
    "esp32 spi corruption": "Check clock speed, wiring, and ensure proper mode (MODE0/MODE3).",
    "esp32 uart garbage data": "Match baud rates, use correct RX/TX pins, and avoid cross-connection.",
    "esp32 camera init fail": "Verify power supply, correct pin mapping, and sufficient PSRAM.",
    "esp32 psram not detected": "Enable PSRAM in settings, use correct module, and check boot logs.",
    "esp8266 ota update timeout": "Increase timeout, ensure Wi-Fi stability, and reduce firmware size.",
    "mqtt broker not reachable": "Check firewall rules, NAT settings, and broker service status.",
    "mqtt tls handshake fail": "Verify certificates, date/time sync, and CA trust store.",
    "esp32 dns lookup fail": "Ensure DNS server is reachable, and try IP address instead of hostname.",
    "esp8266 connection reset": "Reduce payload size, increase keepalive, and check broker logs.",
    "esp32 http 404 error": "Check server path, API endpoint, and case sensitivity.",
    "esp32 memory leak": "Use heap_caps_get_free_size to monitor leaks, and free unused pointers.",
    "esp8266 gpio state random on boot": "Set default pin states early in setup(), avoid floating pins.",
    "esp8266 slow mqtt publish": "Batch data, increase QoS only when needed, and check Wi-Fi RSSI.",
    "esp32 dac output noisy": "Use filtering, avoid heavy Wi-Fi traffic during DAC operation.",
    "esp32 nvs storage corrupt": "Reinitialize NVS, avoid frequent writes, and check flash health.",
    "esp8266 tcp connection fail": "Verify IP/port, check firewall, and ensure AP isolation is off.",
    "esp8266 low signal rssi": "Improve antenna placement, use external antenna if possible.",
    "esp32 task watchdog trigger": "Split tasks into smaller chunks, avoid blocking in FreeRTOS tasks.",
    "esp8266 brownout reset": "Use stable 3.3V power, add capacitors to handle spikes.",
    "mqtt message duplication": "Avoid re-publishing retained messages unnecessarily.",
    "esp32 random reboot": "Check for stack overflow, memory corruption, or overheating.",
    "esp32 lora not transmitting": "Check frequency settings, wiring, and antenna connection.",
    "esp32 ntp sync fail": "Ensure UDP port 123 is open, check time server availability.",
    "esp32 websocket disconnect": "Check ping interval, buffer sizes, and server stability.",
    "esp8266 heap fragmentation": "Reuse buffers, free memory quickly after use.",
    "esp32 firmware too large": "Enable partition scheme with larger app space.",
    "esp8266 http post fail": "Check content-type header and payload format.",
    "esp32 json parse error": "Check JSON syntax, reduce nesting, and increase buffer size.",
    "esp8266 ssl not supported": "Use BearSSL, reduce cipher list, and ensure enough heap.",
    "mqtt wildcard subscription not matching": "Check topic hierarchy, ensure correct +/# usage.",
}

class EnhancedChatBot:
    """Enhanced offline-only chatbot using local knowledge base"""

    def __init__(self, debug=False):
        self.debug = debug
        self.search_cache = {}
        self.analyzer = None
        self.wireshark = None

    def get_ai_response(self, query: str) -> str:
        """Get response only from offline KB"""
        kb_key = query.lower().strip()
        if kb_key in OFFLINE_KB:
            return OFFLINE_KB[kb_key]
        return "Sorry, I don’t have an offline solution for that query."

    def search(self, query, max_results=5, include_explanation=True):
        """Offline-only search"""
        if not query:
            return {"error": "Empty query"}

        cached = self.search_cache.get(query)
        if cached:
            return cached

        kb_key = query.lower().strip()
        explanation = OFFLINE_KB.get(kb_key, None)

        result = {
            "query": query,
            "explanation": explanation or "No offline entry found.",
            "results": [],
            "timestamp": datetime.now().isoformat()
        }

        self.search_cache[query] = result
        return result

    def chat(self, message):
        """Chat only with offline KB"""
        return self.get_ai_response(message)

    def analyze_logs(self, logs):
        """Offline log analysis placeholder"""
        return "Log analysis is not available in offline mode."

    def debug_issue(self, error_message):
        """Offline issue debugging using KB only"""
        return self.get_ai_response(error_message)

# ==============================================
# DATA VISUALIZATION
# ==============================================

class EnhancedDataVisualizer:
    """Interactive data visualization with multiple plot types"""
    
    def __init__(self, master):
        self.master = master
        self.figure = plt.Figure(figsize=(10, 6), dpi=100)
        self.canvas = FigureCanvasTkAgg(self.figure, master=self.master)
        self.canvas.get_tk_widget().pack(side=tk.TOP, fill=tk.BOTH, expand=True)
        self.current_data = None
        self.plot_type = "line"
        self.search_term = ""
        
        # Add control frame
        self.control_frame = ttk.Frame(self.master)
        self.control_frame.pack(fill=tk.X, padx=5, pady=5)
        
        ttk.Label(self.control_frame, text="Search Events:").pack(side=tk.LEFT, padx=5)
        self.search_entry = ttk.Entry(self.control_frame, width=30)
        self.search_entry.pack(side=tk.LEFT, padx=5)
        ttk.Button(self.control_frame, text="Search", command=self.apply_search).pack(side=tk.LEFT, padx=5)

        # Add detailed report panel
        self.report_text = tk.Text(self.master, height=10, wrap=tk.WORD)
        self.report_text.pack(fill=tk.BOTH, padx=5, pady=5, expand=True)
        self.report_text.config(state=tk.DISABLED)
        
    def update_plot(self, data, plot_type="line"):
        """Update the visualization with new data"""
        self.plot_type = plot_type
        self.figure.clear()
        
        if isinstance(data, pd.DataFrame):
            data = self._prepare_data(data)
            
            if plot_type == "pie":
                self._create_pie_chart(data)
            elif plot_type == "detailed_line":
                self._create_detailed_line_chart(data)
            elif plot_type == "line":
                self._create_basic_line_chart(data)
            elif plot_type == "scatter":
                self._create_scatter_plot(data)
            elif plot_type == "histogram":
                self._create_histogram(data)
            elif plot_type == "boxplot":
                self._create_boxplot(data)
                
            self.figure.tight_layout()
            self.canvas.draw()
            self.current_data = data
            self._generate_detailed_report(data)

    def _prepare_data(self, data):
        """Prepare data for visualization"""
        if 'timestamp' in data.columns:
            data['timestamp'] = pd.to_datetime(data['timestamp'])
            data.set_index('timestamp', inplace=True)
        
        if 'raw' in data.columns:
            data['event_type'] = data['raw'].apply(self._classify_event)
        
        return data
    
    def _classify_event(self, text):
        """Classify log events into categories"""
        text = str(text).lower()
        if 'error' in text:
            return 'Error'
        elif 'warn' in text:
            return 'Warning'
        elif 'fail' in text:
            return 'Failure'
        elif 'start' in text:
            return 'Startup'
        elif 'stop' in text:
            return 'Shutdown'
        elif 'connect' in text:
            return 'Connection'
        else:
            return 'Information'

    def _generate_detailed_report(self, data):
        """Generate textual report from data"""
        self.report_text.config(state=tk.NORMAL)
        self.report_text.delete(1.0, tk.END)

        if 'event_type' in data.columns:
            event_counts = data['event_type'].value_counts()
            total = len(data)
            self.report_text.insert(tk.END, f"📋 Detailed Report:\n\n")
            for event, count in event_counts.items():
                percentage = (count / total) * 100
                self.report_text.insert(tk.END, f"• {event}: {count} entries ({percentage:.2f}%)\n")
        else:
            self.report_text.insert(tk.END, "No 'event_type' column found in data.")

        self.report_text.config(state=tk.DISABLED)

    def _create_pie_chart(self, data):
        """Create pie chart visualization"""
        ax = self.figure.add_subplot(111)
        if 'event_type' in data.columns:
            event_counts = data['event_type'].value_counts()

            if self.search_term:
                event_counts = event_counts[event_counts.index.str.contains(self.search_term, case=False)]

            if not event_counts.empty:
                colors = plt.cm.Set3(np.linspace(0, 1, len(event_counts)))
                wedges, texts, autotexts = ax.pie(
                    event_counts,
                    labels=None,
                    colors=colors,
                    autopct='%1.1f%%',
                    startangle=140,
                    pctdistance=0.8,
                    textprops={'fontsize': 8}
                )

                centre_circle = plt.Circle((0, 0), 0.70, fc='white')
                ax.add_artist(centre_circle)

                ax.set_title('📊 Event Distribution (Pie View)', fontsize=12)
                ax.axis('equal')

                ax.legend(
                    wedges, event_counts.index,
                    title="Event Types",
                    loc="center left",
                    bbox_to_anchor=(1, 0, 0.5, 1),
                    fontsize=9
                )
            else:
                ax.text(0.5, 0.5, 'No matching events found', ha='center', va='center')
        else:
            ax.text(0.5, 0.5, 'No event data available', ha='center', va='center')

    def _create_detailed_line_chart(self, data):
        """Create detailed line chart with annotations"""
        ax = self.figure.add_subplot(111)
        numeric_cols = data.select_dtypes(include=[np.number]).columns

        if not numeric_cols.empty:
            for col in numeric_cols:
                ax.plot(data.index, data[col], label=col, marker='o', markersize=4)

                if 'event_type' in data.columns:
                    events = data[data['event_type'] != 'Information']
                    for idx, row in events.iterrows():
                        ax.annotate(
                            row['event_type'],
                            xy=(idx, row[numeric_cols[0]] if len(numeric_cols) > 0 else 0),
                            xytext=(10, 20),
                            textcoords='offset points',
                            arrowprops=dict(arrowstyle="->"),
                            bbox=dict(boxstyle='round,pad=0.5', fc='yellow', alpha=0.5)
                        )

            ax.set_xlabel('Time')
            ax.set_ylabel('Value')
            ax.set_title('Detailed Line Plot with Events')
            ax.legend()
            ax.grid(True)
            plt.setp(ax.get_xticklabels(), rotation=45, ha='right')
        else:
            ax.text(0.5, 0.5, 'No numeric data available', ha='center', va='center')

    def _create_basic_line_chart(self, data):
        """Create basic line chart"""
        ax = self.figure.add_subplot(111)
        numeric_cols = data.select_dtypes(include=[np.number]).columns

        if not numeric_cols.empty:
            for col in numeric_cols:
                ax.plot(data.index, data[col], label=col)
            ax.set_xlabel('Time')
            ax.set_ylabel('Value')
            ax.set_title('Line Plot of Serial Data')
            ax.legend()
            ax.grid(True)
        else:
            ax.text(0.5, 0.5, 'No numeric data available', ha='center', va='center')

    def _create_scatter_plot(self, data):
        """Create scatter plot"""
        ax = self.figure.add_subplot(111)
        numeric_cols = data.select_dtypes(include=[np.number]).columns

        if len(numeric_cols) >= 2:
            ax.scatter(data[numeric_cols[0]], data[numeric_cols[1]], alpha=0.5)
            ax.set_xlabel(numeric_cols[0])
            ax.set_ylabel(numeric_cols[1])
            ax.set_title('Scatter Plot')
            ax.grid(True)
        elif len(numeric_cols) == 1:
            ax.scatter(data.index, data[numeric_cols[0]], alpha=0.5)
            ax.set_xlabel('Time')
            ax.set_ylabel(numeric_cols[0])
            ax.set_title('Scatter Plot')
            ax.grid(True)
        else:
            ax.text(0.5, 0.5, 'Not enough numeric data', ha='center', va='center')

    def _create_histogram(self, data):
        """Create histogram"""
        ax = self.figure.add_subplot(111)
        numeric_cols = data.select_dtypes(include=[np.number]).columns

        if not numeric_cols.empty:
            data[numeric_cols[0]].hist(ax=ax, bins=20, edgecolor='black')
            ax.set_xlabel(numeric_cols[0])
            ax.set_ylabel('Frequency')
            ax.set_title('Histogram')
            ax.grid(True)
        else:
            ax.text(0.5, 0.5, 'No numeric data available', ha='center', va='center')

    def _create_boxplot(self, data):
        """Create boxplot"""
        ax = self.figure.add_subplot(111)
        numeric_cols = data.select_dtypes(include=[np.number]).columns

        if not numeric_cols.empty:
            data[numeric_cols].boxplot(ax=ax)
            ax.set_title('Box Plot')
            ax.grid(True)

            if len(numeric_cols) > 3:
                plt.setp(ax.get_xticklabels(), rotation=45, ha='right')
        else:
            ax.text(0.5, 0.5, 'No numeric data available', ha='center', va='center')

    def apply_search(self):
        """Apply search filter to current visualization"""
        self.search_term = self.search_entry.get()
        if self.current_data is not None:
            self.update_plot(self.current_data, self.plot_type)

    def save_plot(self, filename=None):
        """Save current plot to file"""
        if not filename:
            filename = filedialog.asksaveasfilename(
                defaultextension=".png",
                filetypes=[
                    ("PNG files", "*.png"),
                    ("PDF files", "*.pdf"),
                    ("SVG files", "*.svg"),
                    ("All files", "*.*")
                ]
            )
            if not filename:
                return None

        self.figure.savefig(filename, bbox_inches='tight', dpi=300)
        return filename

# ==============================================
# REPORT GENERATOR
# ==============================================

class ReportGenerator:
    """Enhanced report generator with multiple formats"""
    
    @staticmethod
    def generate_report(data, report_type='html', title="Analysis Report"):
        """Generate report in specified format"""
        if report_type == 'html':
            return ReportGenerator.generate_html_report(data, title)
        elif report_type == 'csv':
            return ReportGenerator.generate_csv_report(data)
        elif report_type == 'ai':
            return ReportGenerator.generate_ai_report(data)
        else:
            return None
            
    @staticmethod
    def generate_html_report(data, title="Analysis Report"):
        """Generate interactive HTML report"""
        # Convert data to DataFrame if it isn't already
        if not isinstance(data, pd.DataFrame):
            try:
                data = pd.DataFrame(data)
            except Exception as e:
                logging.error(f"Failed to convert data to DataFrame: {str(e)}")
                return None
                
        # Generate HTML components
        stats_html = ReportGenerator._generate_stats_html(data)
        data_table = ReportGenerator._generate_data_table(data)
        csv_data = ReportGenerator._generate_csv_data(data)
        
        # Generate complete HTML
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>{title}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1 {{ color: #2c3e50; }}
                .section {{ margin-bottom: 30px; }}
                table {{ border-collapse: collapse; width: 100%; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #f2f2f2; }}
                .action-buttons {{ margin-bottom: 20px; }}
                .button-group {{ display: flex; gap: 10px; margin-top: 10px; }}
                .export-btn {{
                    padding: 8px 16px;
                    background-color: #4CAF50;
                    color: white;
                    border: none;
                    border-radius: 4px;
                    cursor: pointer;
                    font-size: 14px;
                }}
                .export-btn:hover {{ background-color: #45a049; }}
            </style>
        </head>
        <body>
            <h1>{title}</h1>
            <p>Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

            <div class="section action-buttons">
                <h2>Export Options</h2>
                <div class="button-group">
                    <button class="export-btn" onclick="generateCSV()">Generate CSV</button>
                    <button class="export-btn" onclick="downloadHTML()">Download HTML</button>
                    <button class="export-btn" onclick="generateAIReport()">Generate AI Report</button>
                </div>
            </div>

            <div class="section">
                <h2>Summary Statistics</h2>
                {stats_html}
            </div>

            <div class="section">
                <h2>Data Overview</h2>
                {data_table}
            </div>

            <script>
                function generateCSV() {{
                    const csvContent = "data:text/csv;charset=utf-8," + encodeURIComponent(`{csv_data}`);
                    const encodedUri = encodeURI(csvContent);
                    const link = document.createElement("a");
                    link.setAttribute("href", encodedUri);
                    link.setAttribute("download", "report.csv");
                    document.body.appendChild(link);
                    link.click();
                    document.body.removeChild(link);
                }}
                
                function downloadHTML() {{
                    const htmlContent = document.documentElement.outerHTML;
                    const blob = new Blob([htmlContent], {{type: 'text/html'}});
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = 'report.html';
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);
                    URL.revokeObjectURL(url);
                }}
                
                function generateAIReport() {{
                    alert("AI Report generation would connect to backend in a real implementation");
                }}
            </script>
        </body>
        </html>
        """
        
        return html
        
    @staticmethod
    def _generate_stats_html(data):
        """Generate statistics summary HTML"""
        if isinstance(data, pd.DataFrame):
            stats = data.describe().to_html()
            return f"""
            <div class="stats-section">
                <h3>Data Statistics</h3>
                {stats}
            </div>
            """
        else:
            return "<p>No statistical data available</p>"
            
    @staticmethod
    def _generate_data_table(data):
        """Generate HTML table for data"""
        if isinstance(data, pd.DataFrame):
            return data.head(100).to_html(index=False)
        elif isinstance(data, list) and len(data) > 0:
            # Convert list of dicts to HTML table
            headers = data[0].keys()
            rows = "\n".join(
                "<tr>" + "".join(f"<td>{item.get(header, '')}</td>" for header in headers) + "</tr>"
                for item in data
            )
            return f"""
            <table>
                <thead><tr>{"".join(f"<th>{header}</th>" for header in headers)}</tr></thead>
                <tbody>{rows}</tbody>
            </table>
            """
        else:
            return "<p>No data available</p>"
            
    @staticmethod
    def _generate_csv_data(data):
        """Generate CSV data string"""
        if isinstance(data, pd.DataFrame):
            return data.to_csv(index=False)
        elif isinstance(data, list) and len(data) > 0:
            # Convert list of dicts to CSV
            headers = data[0].keys()
            rows = "\n".join(
                ",".join(str(item.get(header, '')) for header in headers)
                for item in data
            )
            return ",".join(headers) + "\n" + rows
        else:
            return "No data available"
            
    @staticmethod
    def generate_csv_report(data):
        """Generate CSV report"""
        csv_data = ReportGenerator._generate_csv_data(data)
        return {
            "report.csv": csv_data
        }
        
    @staticmethod
    def generate_ai_report(data):
        """Generate AI analysis report using ChatGPT"""
        if not openai.api_key:
            return None
            
        try:
            # Prepare prompt based on data type
            if isinstance(data, pd.DataFrame):
                prompt = f"""
                Analyze this dataset and provide insights:
                
                Dataset shape: {data.shape}
                Columns: {', '.join(data.columns)}
                Sample data:
                {data.head().to_string()}
                
                Provide:
                1. Key observations
                2. Potential patterns
                3. Data quality issues
                4. Recommendations for further analysis
                """
            elif isinstance(data, list):
                prompt = f"""
                Analyze this data and provide insights:
                
                Data sample:
                {json.dumps(data[:5], indent=2)}
                
                Provide:
                1. Key observations
                2. Potential patterns
                3. Data quality issues
                4. Recommendations for further analysis
                """
            else:
                prompt = f"""
                Analyze this data and provide insights:
                
                {str(data)}
                
                Provide:
                1. Key observations
                2. Potential patterns
                3. Data quality issues
                4. Recommendations for further analysis
                """
            
            response = openai.ChatCompletion.create(
                model="gpt-3.5-turbo",
                messages=[
                    {"role": "system", "content": "You are a data analyst providing insights about datasets."},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=1000
            )
            
            return response.choices[0].message.content
        except Exception as e:
            logging.error(f"AI report generation failed: {str(e)}")
            return None

# ==============================================
# SERIAL MONITOR IMPLEMENTATION
# ==============================================

class SerialMonitor:
    """Monitor serial port and manage data collection"""
    
    def __init__(self, log_text_widget=None, visualizer=None, chatbot=None):
        self.serial_port = None
        self.baud_rate = 115200
        self.log_filename = None
        self.report_filename = None
        self.start_time = time.time()
        self.log_text_widget = log_text_widget
        self.visualizer = visualizer
        self.chatbot = chatbot
        self.serial_connection = None
        self._initialize_filenames()
        self.data_buffer = []
        self.columns = ['timestamp', 'value']
        self.last_command_time = 0
        self.command_delay = 0.5  # Minimum delay between commands in seconds
        self.auto_save_interval = 1800  # 30 minutes in seconds
        self.auto_save_thread = None
        self.auto_save_running = False
        
    def _initialize_filenames(self):
        """Initialize log and report filenames with timestamp"""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        log_dir = os.path.join(script_dir, "logs")
        report_dir = os.path.join(script_dir, "reports")
        os.makedirs(log_dir, exist_ok=True)
        os.makedirs(report_dir, exist_ok=True)

        self.log_filename = os.path.join(log_dir, f"{timestamp}_log.txt")
        self.report_filename = os.path.join(report_dir, f"{timestamp}_data.csv")

    def _parse_serial_line(self, line):
        """Parse incoming serial data and extract information"""
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        parsed = {'timestamp': ts, 'raw': line}
        
        # Enhanced parsing
        if ',' in line:
            values = line.split(',')
            for i, val in enumerate(values):
                parsed[f'value_{i+1}'] = float(val) if val.replace('.','',1).isdigit() else val
        elif '=' in line:
            pairs = re.findall(r'(\w+)=([^,\s]+)', line)
            for key, val in pairs:
                parsed[key] = float(val) if val.replace('.','',1).isdigit() else val
        elif line.startswith('{') and line.endswith('}'):
            try:
                json_data = json.loads(line)
                parsed.update(json_data)
            except json.JSONDecodeError:
                pass
        
        numbers = re.findall(r"[-+]?\d*\.\d+|\d+", line)
        if numbers:
            for i, num in enumerate(numbers[:5]):
                parsed[f'num_{i+1}'] = float(num)
        
        self._safe_log_insert(f"[{ts}] {line}\n")
        self.data_buffer.append(parsed)
        
        if len(self.data_buffer) % 10 == 0 and self.visualizer:
            self.update_visualization()
            
        if self.chatbot and ('error' in line.lower() or 'fail' in line.lower()):
            advice = self.chatbot.troubleshoot(line)
            self._safe_log_insert(f"🤖 Troubleshooter: {advice}\n")
            
        return parsed
    
    def update_visualization(self):
        """Update the data visualization with current data"""
        if not self.data_buffer:
            return
            
        df = pd.DataFrame(self.data_buffer)
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            df.set_index('timestamp', inplace=True)
        
        if self.visualizer:
            self.visualizer.update_plot(df, self.visualizer.plot_type)

    def _safe_log_insert(self, text):
        """Thread-safe log text insertion"""
        if self.log_text_widget:
            self.log_text_widget.after(0, lambda: self.log_text_widget.insert(tk.END, text))
            self.log_text_widget.after(0, lambda: self.log_text_widget.see(tk.END))

    def load_log_file(self, filename):
        """Load and parse existing log file"""
        try:
            with open(filename, 'r') as f:
                lines = f.readlines()
                
            self._safe_log_insert(f"\n📂 Loading log file: {filename}\n")
            self.data_buffer = []
            
            for line in lines:
                log_line = re.sub(r'^\[\d{2}:\d{2}:\d{2}\.\d{3}\]\s*', '', line.strip())
                if log_line:
                    self._parse_serial_line(log_line)
            
            # Analyze the loaded logs with chatbot
            analysis = self.chatbot.analyze_logs([d['raw'] for d in self.data_buffer])
            self._safe_log_insert(f"\n🔍 Log Analysis:\n{analysis}\n")
            
            self.update_visualization()
            self._safe_log_insert(f"✅ Loaded {len(lines)} log entries\n")
            return True
            
        except Exception as e:
            self._safe_log_insert(f"❌ Error loading log file: {str(e)}\n")
            return False

    def serial_reader(self):
        """Main serial port reading loop"""
        global stop_thread
        
        try:
            self.serial_connection = serial.Serial(
                self.serial_port, 
                self.baud_rate, 
                timeout=1
            )
            
            self._safe_log_insert(f"📡 Listening to {self.serial_port} at {self.baud_rate} baud...\n")

            with open(self.log_filename, "w") as logfile:
                while not stop_thread:
                    try:
                        if self.serial_connection.in_waiting:
                            line = self.serial_connection.readline().decode(errors="ignore").strip()
                            if line:
                                logfile.write(f"{datetime.now().isoformat()},{line}\n")
                                logfile.flush()
                                self._parse_serial_line(line)
                                
                    except Exception as e:
                        self._safe_log_insert(f"⚠️ Serial read error: {str(e)}\n")
                        break
                        
        except Exception as e:
            self._safe_log_insert(f"❌ Serial init error: {str(e)}\n")
        finally:
            if self.serial_connection and self.serial_connection.is_open:
                self.serial_connection.close()
            self._safe_log_insert("⏹️ Serial monitoring stopped\n")

    def send_serial_command(self, command):
        """Send command to serial device with timing control"""
        if not self.serial_connection or not self.serial_connection.is_open:
            self._safe_log_insert("❌ Serial connection not established\n")
            return False
            
        # Ensure minimum delay between commands
        current_time = time.time()
        if current_time - self.last_command_time < self.command_delay:
            time.sleep(self.command_delay - (current_time - self.last_command_time))
            
        try:
            if not command.endswith('\n'):
                command += '\n'
                
            self.serial_connection.write(command.encode())
            self.last_command_time = time.time()
            self._safe_log_insert(f"📤 Sent command: {command.strip()}\n")
            return True
        except Exception as e:
            self._safe_log_insert(f"❌ Error sending command: {e}\n")
            return False

    def start_auto_save(self):
        """Start the automatic log saving thread"""
        if not self.auto_save_running:
            self.auto_save_running = True
            self.auto_save_thread = threading.Thread(target=self._auto_save_loop, daemon=True)
            self.auto_save_thread.start()
            
    def stop_auto_save(self):
        """Stop the automatic log saving"""
        self.auto_save_running = False
        if self.auto_save_thread:
            self.auto_save_thread.join(timeout=1)
            
    def _auto_save_loop(self):
        """Background thread for auto-saving logs"""
        while self.auto_save_running:
            time.sleep(self.auto_save_interval)
            if self.data_buffer:
                self._save_current_logs()
                
    def _save_current_logs(self):
        """Save current logs with timestamped filename"""
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        log_dir = os.path.join(script_dir, "logs", "auto_saved")
        os.makedirs(log_dir, exist_ok=True)
        filename = os.path.join(log_dir, f"serial_log_{timestamp}.txt")
        
        try:
            with open(filename, "w") as f:
                for entry in self.data_buffer:
                    f.write(f"{entry['timestamp']},{entry['raw']}\n")
            self._safe_log_insert(f"⏱️ Auto-saved logs to {filename}\n")
        except Exception as e:
            self._safe_log_insert(f"⚠️ Failed to auto-save logs: {str(e)}\n")

    def generate_report(self, report_type="csv", format="detailed"):
        """Generate report with optional format"""
        if not self.data_buffer:
            return None
            
        try:
            if format == "detailed":
                analysis = {
                    "total_errors": sum(1 for e in self.data_buffer if "error" in e['raw'].lower()),
                    "total_warnings": sum(1 for e in self.data_buffer if "warn" in e['raw'].lower()),
                    "total_mqtt": sum(1 for e in self.data_buffer if "mqtt" in e['raw'].lower()),
                    "detailed_analysis": self._analyze_logs(),
                    "raw_data": self.data_buffer
                }
            else:
                analysis = {
                    "total_errors": sum(1 for e in self.data_buffer if "error" in e['raw'].lower()),
                    "total_warnings": sum(1 for e in self.data_buffer if "warn" in e['raw'].lower()),
                    "total_mqtt": sum(1 for e in self.data_buffer if "mqtt" in e['raw'].lower())
                }
                
            if report_type == "csv":
                df = pd.DataFrame(self.data_buffer)
                df.to_csv(self.report_filename, index=False)
                return {"path": self.report_filename}
                
            elif report_type == "html":
                html = ReportGenerator.generate_html_report(
                    analysis,
                    title=f"Serial Data Report - {datetime.now().strftime('%Y-%m-%d')}"
                )
                if html:
                    html_path = self.report_filename.replace('.csv', '.html')
                    with open(html_path, 'w') as f:
                        f.write(html)
                    return {"path": html_path}
                    
            elif report_type == "ai":
                analysis = ReportGenerator.generate_ai_report(analysis)
                if analysis:
                    ai_path = self.report_filename.replace('.csv', '_ai.txt')
                    with open(ai_path, 'w') as f:
                        f.write(analysis)
                    return {"path": ai_path, "analysis": analysis}
                    
        except Exception as e:
            logging.error(f"Report generation failed: {str(e)}")
            return None

    def _analyze_logs(self):
        """Generate detailed log analysis"""
        if not self.data_buffer:
            return ""
            
        try:
            # Group logs by type
            error_logs = [e for e in self.data_buffer if "error" in e['raw'].lower()]
            warning_logs = [e for e in self.data_buffer if "warn" in e['raw'].lower()]
            mqtt_logs = [e for e in self.data_buffer if "mqtt" in e['raw'].lower()]
            
            analysis = "=== Detailed Log Analysis ===\n"
            analysis += f"Total entries: {len(self.data_buffer)}\n"
            analysis += f"Errors: {len(error_logs)}\n"
            analysis += f"Warnings: {len(warning_logs)}\n"
            analysis += f"MQTT messages: {len(mqtt_logs)}\n\n"
            
            if error_logs:
                analysis += "=== Common Errors ===\n"
                error_counts = Counter(e['raw'] for e in error_logs)
                for error, count in error_counts.most_common(5):
                    analysis += f"{count}x {error}\n"
                    
            if mqtt_logs:
                analysis += "\n=== MQTT Analysis ===\n"
                topics = Counter()
                for entry in mqtt_logs:
                    if "topic" in entry:
                        topics[entry['topic']] += 1
                    elif "subscribe" in entry['raw'].lower():
                        topics[entry['raw'].split()[-1]] += 1
                        
                for topic, count in topics.most_common():
                    analysis += f"{count}x {topic}\n"
                    
            return analysis
            
        except Exception as e:
            return f"Analysis error: {str(e)}"

# ==============================================
# MAIN APPLICATION WINDOW
# ==============================================

class SerialMonitorApp(tk.Tk):
    """Main application window for serial monitoring"""
    
    def __init__(self):
        super().__init__()
        self.title("Enhanced Serial Monitor with AI")
        self.geometry("1400x900")
        
        # Initialize components
        self.chatbot = EnhancedChatBot(debug=True)
        self.serial_monitor = None
        self.serial_thread = None
        
        # Configure theme
        self._configure_styles()
        
        # Create GUI elements
        self._create_widgets()
        
        # Initialize ports
        self.refresh_ports()

    def _configure_styles(self):
        """Configure application theme and styles"""
        self.bg_color = "#f0f8ff"  # Alice blue
        self.fg_color = "#333333"
        self.accent_color = "#4682b4"  # Steel blue
        self.highlight_color = "#5f9ea0"  # Cadet blue
        
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure('.', background=self.bg_color, foreground=self.fg_color)
        self.style.configure('TFrame', background=self.bg_color)
        self.style.configure('TLabel', background=self.bg_color, foreground=self.fg_color)
        self.style.configure('TButton', background=self.accent_color, foreground='white', 
                           padding=5, font=('Arial', 10))
        self.style.map('TButton', 
                      background=[('active', self.highlight_color), ('pressed', self.highlight_color)])
        self.style.configure('TNotebook', background=self.bg_color)
        self.style.configure('TNotebook.Tab', background=self.bg_color, padding=[10, 5])
        self.style.map('TNotebook.Tab', 
                      background=[('selected', self.accent_color), ('active', self.highlight_color)],
                      foreground=[('selected', 'white'), ('active', 'white')])

    def _create_widgets(self):
        """Create all GUI widgets"""
        # Main container
        main_frame = ttk.Frame(self)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Left panel (controls)
        left_panel = ttk.Frame(main_frame, width=300, style='TFrame')
        left_panel.pack(side=tk.LEFT, fill=tk.Y, padx=5, pady=5)
        
        # Header with logo
        header_frame = ttk.Frame(left_panel)
        header_frame.pack(fill=tk.X, pady=(0, 10))
        
        try:
            logo_img = Image.open(os.path.join(script_dir, "logo.png"))
            logo_img = logo_img.resize((40, 40), Image.Resampling.LANCZOS)
            self.logo = ImageTk.PhotoImage(logo_img)
            ttk.Label(header_frame, image=self.logo).pack(side=tk.LEFT, padx=5)
        except:
            pass
            
        ttk.Label(header_frame, text="Serial Monitor", font=('Arial', 14, 'bold')).pack(side=tk.LEFT)
        
        # Serial Port Configuration
        config_frame = ttk.LabelFrame(left_panel, text="Serial Port Configuration", padding=10)
        config_frame.pack(fill=tk.X, padx=5, pady=5)
        
        ttk.Label(config_frame, text="Port:").grid(row=0, column=0, sticky=tk.W)
        self.port_var = tk.StringVar()
        self.port_menu = ttk.Combobox(config_frame, textvariable=self.port_var)
        self.port_menu.grid(row=0, column=1, sticky=tk.EW, padx=5)
        
        ttk.Label(config_frame, text="Baud Rate:").grid(row=1, column=0, sticky=tk.W)
        self.baud_var = tk.StringVar(value="115200")
        baud_menu = ttk.Combobox(config_frame, textvariable=self.baud_var, 
                                values=["9600", "19200", "38400", "57600", "115200"])
        baud_menu.grid(row=1, column=1, sticky=tk.EW, padx=5)
        
        ttk.Button(config_frame, text="Refresh Ports", command=self.refresh_ports
                  ).grid(row=2, column=0, columnspan=2, pady=5, sticky=tk.EW)
        
        # Control Buttons
        control_frame = ttk.LabelFrame(left_panel, text="Controls", padding=10)
        control_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.start_btn = ttk.Button(control_frame, text="Start Monitoring", command=self.start_monitoring)
        self.start_btn.pack(fill=tk.X, pady=2)
        
        self.stop_btn = ttk.Button(control_frame, text="Stop Monitoring", command=self.stop_monitoring, state=tk.DISABLED)
        self.stop_btn.pack(fill=tk.X, pady=2)
        
        self.load_btn = ttk.Button(control_frame, text="Load Log File", command=self.load_log_file)
        self.load_btn.pack(fill=tk.X, pady=2)
        
        # Command Interface
        cmd_frame = ttk.LabelFrame(left_panel, text="Device Commands", padding=10)
        cmd_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.reset_btn = ttk.Button(cmd_frame, text="Send Reset", command=lambda: self.send_command("reset"), state=tk.DISABLED)
        self.reset_btn.pack(fill=tk.X, pady=2)
        
        self.custom_cmd_btn = ttk.Button(cmd_frame, text="Custom Command", command=self.send_custom_command, state=tk.DISABLED)
        self.custom_cmd_btn.pack(fill=tk.X, pady=2)
        
        # Visualization Controls
        vis_frame = ttk.LabelFrame(left_panel, text="Visualization", padding=10)
        vis_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.plot_type_var = tk.StringVar(value="line")
        ttk.Radiobutton(vis_frame, text="Line Plot", variable=self.plot_type_var, value="line"
                       ).pack(anchor=tk.W)
        ttk.Radiobutton(vis_frame, text="Scatter Plot", variable=self.plot_type_var, value="scatter"
                       ).pack(anchor=tk.W)
        ttk.Radiobutton(vis_frame, text="Histogram", variable=self.plot_type_var, value="histogram"
                       ).pack(anchor=tk.W)
        ttk.Radiobutton(vis_frame, text="Box Plot", variable=self.plot_type_var, value="boxplot"
                       ).pack(anchor=tk.W)
        
        self.update_plot_btn = ttk.Button(vis_frame, text="Update Plot", command=self.update_plot)
        self.update_plot_btn.pack(fill=tk.X, pady=5)
        
        self.save_plot_btn = ttk.Button(vis_frame, text="Save Plot", command=self.save_plot, state=tk.DISABLED)
        self.save_plot_btn.pack(fill=tk.X, pady=2)
        
        # Report Generation
        report_frame = ttk.LabelFrame(left_panel, text="Reports", padding=10)
        report_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.csv_report_btn = ttk.Button(report_frame, text="Generate CSV Report", command=lambda: self.generate_report("csv"), state=tk.DISABLED)
        self.csv_report_btn.pack(fill=tk.X, pady=2)
        
        self.html_report_btn = ttk.Button(report_frame, text="Generate HTML Report", command=lambda: self.generate_report("html"), state=tk.DISABLED)
        self.html_report_btn.pack(fill=tk.X, pady=2)
        
        self.ai_report_btn = ttk.Button(report_frame, text="Generate AI Report", command=lambda: self.generate_report("ai"), state=tk.DISABLED)
        self.ai_report_btn.pack(fill=tk.X, pady=2)
        
        # Right panel (log and visualization)
        right_panel = ttk.Frame(main_frame)
        right_panel.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Notebook for tabs
        self.notebook = ttk.Notebook(right_panel)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Log tab
        log_frame = ttk.Frame(self.notebook)
        self.notebook.add(log_frame, text="Serial Log")
        
        self.log_text = scrolledtext.ScrolledText(
            log_frame, 
            wrap=tk.WORD,
            font=('Consolas', 10),
            bg='#ffffff',
            fg='#333333',
            insertbackground='#333333'
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)
        
        # Visualization tab
        vis_tab = ttk.Frame(self.notebook)
        self.notebook.add(vis_tab, text="Data Visualization")
        self.visualizer = EnhancedDataVisualizer(vis_tab)
        
        # Chatbot tab
        chat_frame = ttk.Frame(self.notebook)
        self.notebook.add(chat_frame, text="Troubleshooting")
        
        self.chat_display = scrolledtext.ScrolledText(
            chat_frame,
            wrap=tk.WORD,
            font=('Arial', 10),
            state=tk.DISABLED,
            bg='#ffffff',
            fg='#333333'
        )
        self.chat_display.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        chat_input_frame = ttk.Frame(chat_frame)
        chat_input_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.chat_input = ttk.Entry(chat_input_frame)
        self.chat_input.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        self.chat_input.bind("<Return>", self.send_chat_message)
        
        ttk.Button(chat_input_frame, text="Send", command=self.send_chat_message
                  ).pack(side=tk.RIGHT)
        
        # Network Analysis Tab
        network_tab = NetworkAnalysisTab(self.notebook, self.chatbot)
        self.notebook.add(network_tab, text="Network Analysis")
        
        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var, relief=tk.SUNKEN)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    def refresh_ports(self):
        """Refresh the list of available serial ports"""
        ports = serial.tools.list_ports.comports()
        port_devices = [port.device for port in ports]
        
        self.port_menu['values'] = port_devices
        if port_devices:
            self.port_var.set(port_devices[0])
        else:
            self.port_var.set("No ports found")
            
    def show_report_dialog(self):
        """Show dialog for report generation options"""
        dialog = tk.Toplevel(self)
        dialog.title("Generate Report")
        dialog.geometry("400x300")
        
        ttk.Label(dialog, text="Select Report Mode:").pack(pady=10)
        
        # Mode selection
        mode_var = tk.StringVar(value="upload")
        
        # Upload Log File option
        upload_frame = ttk.Frame(dialog)
        upload_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Radiobutton(upload_frame, text="Upload Log File", variable=mode_var, value="upload").pack(anchor=tk.W)
        
        # Live Capture option
        live_frame = ttk.Frame(dialog)
        live_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Radiobutton(live_frame, text="Live Serial Capture", variable=mode_var, value="live").pack(anchor=tk.W)
        
        # Report format options
        ttk.Label(dialog, text="Report Format:").pack(pady=10)
        format_var = tk.StringVar(value="detailed")
        ttk.Radiobutton(dialog, text="Summary Only", variable=format_var, value="summary").pack(anchor=tk.W)
        ttk.Radiobutton(dialog, text="Detailed Analysis", variable=format_var, value="detailed").pack(anchor=tk.W)
        
        def generate():
            mode = mode_var.get()
            report_format = format_var.get()
            dialog.destroy()
            
            if mode == "upload":
                self.load_log_file()
            else:
                if not self.serial_monitor or not self.serial_thread.is_alive():
                    self.start_monitoring()
                self.generate_report(format=report_format)
        
        ttk.Button(dialog, text="Generate Report", command=generate).pack(pady=20)

    def start_monitoring(self):
        """Start serial monitoring thread"""
        global stop_thread
        stop_thread = False
        
        port = self.port_var.get()
        if port == "No ports found":
            messagebox.showerror("Error", "No serial ports available!")
            return
            
        try:
            baud = int(self.baud_var.get())
        except ValueError:
            messagebox.showerror("Error", "Invalid baud rate!")
            return
            
        self.serial_monitor = SerialMonitor(
            log_text_widget=self.log_text,
            visualizer=self.visualizer,
            chatbot=self.chatbot
        )
        self.serial_monitor.serial_port = port
        self.serial_monitor.baud_rate = baud
        
        self.serial_thread = threading.Thread(
            target=self.serial_monitor.serial_reader,
            daemon=True
        )
        self.serial_thread.start()
        
        # Update UI
        self.toggle_controls(True)
        self.log_text.insert(tk.END, f"📡 Started monitoring on {port} at {baud} baud\n")
        self.status_var.set(f"Monitoring {port} at {baud} baud")

    def stop_monitoring(self):
        """Stop serial monitoring"""
        global stop_thread
        stop_thread = True
        
        if self.serial_thread and self.serial_thread.is_alive():
            self.serial_thread.join(timeout=2)
            
        self.toggle_controls(False)
        self.log_text.insert(tk.END, "⏹️ Monitoring stopped\n")
        self.status_var.set("Ready")
        
    def toggle_controls(self, monitoring):
        """Enable/disable controls based on monitoring state"""
        state = tk.DISABLED if monitoring else tk.NORMAL
        self.port_menu.config(state=state)
        
        # Toggle button states
        self.start_btn.config(state=tk.DISABLED if monitoring else tk.NORMAL)
        self.stop_btn.config(state=tk.NORMAL if monitoring else tk.DISABLED)
        self.reset_btn.config(state=tk.NORMAL if monitoring else tk.DISABLED)
        self.custom_cmd_btn.config(state=tk.NORMAL if monitoring else tk.DISABLED)
        
        # Enable report buttons if we have data
        has_data = self.serial_monitor and len(self.serial_monitor.data_buffer) > 0
        self.csv_report_btn.config(state=tk.NORMAL if has_data else tk.DISABLED)
        self.html_report_btn.config(state=tk.NORMAL if has_data else tk.DISABLED)
        self.ai_report_btn.config(state=tk.NORMAL if has_data and openai.api_key else tk.DISABLED)
        self.save_plot_btn.config(state=tk.NORMAL if has_data else tk.DISABLED)
        
    def load_log_file(self):
        """Load log file dialog"""
        filename = filedialog.askopenfilename(
            title="Select Log File",
            filetypes=[("Text files", "*.txt"), ("Log files", "*.log"), ("All files", "*.*")]
        )
        if filename:
            if not self.serial_monitor:
                self.serial_monitor = SerialMonitor(
                    log_text_widget=self.log_text,
                    visualizer=self.visualizer,
                    chatbot=self.chatbot
                )
                
            if self.serial_monitor.load_log_file(filename):
                self.toggle_controls(False)  # Not monitoring, but have data
                self.status_var.set(f"Loaded log file: {os.path.basename(filename)}")
                
    def send_command(self, command):
        """Send command to serial device"""
        if self.serial_monitor:
            success = self.serial_monitor.send_serial_command(command)
            if not success:
                messagebox.showerror("Error", "Failed to send command. Check serial connection.")
            
    def send_custom_command(self):
        """Dialog for sending custom command"""
        command = simpledialog.askstring(
            "Custom Command", 
            "Enter command to send to device:",
            parent=self
        )
        if command:
            self.send_command(command)
            
    def update_plot(self):
        """Update data visualization"""
        if self.serial_monitor and hasattr(self.serial_monitor, 'data_buffer'):
            self.visualizer.plot_type = self.plot_type_var.get()
            self.serial_monitor.update_visualization()
            
    def save_plot(self):
        """Save current plot to file"""
        if self.visualizer and self.visualizer.current_data is not None:
            self.visualizer.save_plot()
            
    def generate_report(self, report_type="csv", format="detailed"):
        """Generate and display report"""
        if not self.serial_monitor:
            messagebox.showerror("Error", "No data available for report")
            return
            
        try:
            report_result = self.serial_monitor.generate_report(report_type, format)
            
            if report_type == "html" and report_result:
                # Open the HTML report in default browser
                try:
                    if isinstance(report_result, dict) and "path" in report_result:
                        webbrowser.open_new_tab(f"file://{os.path.abspath(report_result['path'])}")
                    else:
                        webbrowser.open_new_tab(f"file://{os.path.abspath(report_result)}")
                except Exception as e:
                    messagebox.showerror("Error", f"Could not open HTML report: {str(e)}")
                    
            elif report_type == "csv" and report_result:
                messagebox.showinfo("Success", f"CSV report generated at:\n{report_result}")
                
            elif report_type == "ai" and report_result:
                messagebox.showinfo("AI Analysis", "AI report generated. Check the log tab for details.")
                
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate report: {str(e)}")

    def send_chat_message(self, event=None):
        """Handle chat message sending"""
        message = self.chat_input.get()
        if not message:
            return
            
        self.chat_display.config(state=tk.NORMAL)
        self.chat_display.insert(tk.END, f"You: {message}\n")
        
        # Get chatbot response
        if "analyze logs" in message.lower() and self.serial_monitor:
            response = self.chatbot.analyze_logs([d['raw'] for d in self.serial_monitor.data_buffer])
        elif "debug" in message.lower():
            response = self.chatbot.debug_issue(message)
        else:
            response = self.chatbot.chat(message)
            
        # Insert response with clickable links
        self.chat_display.insert(tk.END, "MARK_99")
        
        # Split response into parts to handle links
        parts = re.split(r'(https?://\S+)', response)
        for i, part in enumerate(parts):
            if i % 2 == 1:  # This is a URL
                self.chat_display.insert(tk.END, part, ('link', part))
            else:
                self.chat_display.insert(tk.END, part)
                
        self.chat_display.insert(tk.END, "\n\n")
        
        # Configure link tags
        self.chat_display.tag_config('link', foreground='blue', underline=1)
        self.chat_display.tag_bind('link', '<Button-1>', lambda e, url=part: webbrowser.open(url))
        
        self.chat_display.config(state=tk.DISABLED)
        self.chat_display.see(tk.END)
        self.chat_input.delete(0, tk.END)
        
    def on_close(self):
        """Handle window close event"""
        global stop_thread
        stop_thread = True
        if hasattr(self, 'serial_thread') and self.serial_thread and self.serial_thread.is_alive():
            self.serial_thread.join(timeout=1)
        self.destroy()

# ==============================================
# MAIN APPLICATION ENTRY POINT
# ==============================================

def main():
    """Main application entry point"""
    app = SerialMonitorApp()
    app.protocol("WM_DELETE_WINDOW", app.on_close)
    app.mainloop()

if __name__ == "__main__":
    main()