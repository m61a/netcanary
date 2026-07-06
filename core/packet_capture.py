"""
BeaconSentry :: packet_capture.py
────────────────────────────────────────────────────────────────────────────
High-Performance Live Traffic Parsing Core

ARCHITECTURE
    [NIC / BPF]
        -> CaptureThread      scapy.sniff(), kernel-level BPF filter,
                               callback kept microsecond-thin
        -> RawPacketQueue      bounded, thread-safe, drop-OLDEST under load
        -> N x ParserWorker    DNS + cleartext-HTTP header extraction
        -> EventQueue          structured DNSEvent / HTTPEvent objects
        -> Downstream          EntropyEngine, BeaconAnalyzer (Phase 2),
                               IsolationForest (Phase 3), Rich Dashboard (Phase 4)

WHY THREADED, NOT PURE ASYNC
    scapy's sniff() runs a tight, C-accelerated capture loop, but the
    `prn` callback fires in THAT SAME thread. If parsing (regex, entropy
    math, ML inference) happened inside the callback, a slow packet would
    stall capture and the kernel would start dropping packets at the NIC
    — exactly the failure mode a detection tool cannot afford. So:

        1. The capture callback does the absolute minimum: timestamp +
           copy raw bytes onto a queue, return immediately.
        2. A pool of worker threads does all real parsing off that queue.
        3. An AsyncBridge (bottom of file) hands events off to asyncio
           for anyone who wants an async/await pipeline downstream
           (e.g. an async Rich dashboard refresh loop) — so the system
           is "async-ready" without paying async's overhead on the
           actual packet-capture hot path.

    This mirrors how production sensors (Zeek, Suricata) separate
    capture from analysis, and why they use ring-buffer/drop-oldest
    policies instead of blocking under load.

Requires: `pip install scapy`
    Linux/macOS: run as root or grant CAP_NET_RAW (`setcap cap_net_raw+eip $(which python3)`)
    Windows: install Npcap first (https://npcap.com)

Author: BeaconSentry Project · License: MIT
"""

from __future__ import annotations

import asyncio
import queue
import re
import threading
import time
import logging
from dataclasses import dataclass
from typing import Callable, List, Optional

logger = logging.getLogger("beaconsentry.capture")

try:
    from scapy.all import sniff, DNS, DNSQR, IP, IPv6, TCP, Raw, Ether
except ImportError:  # pragma: no cover
    raise SystemExit(
        "scapy is required for packet_capture.py.\n"
        "Install with:  pip install scapy\n"
        "Linux/macOS capture requires root (sudo) or CAP_NET_RAW.\n"
        "Windows requires Npcap: https://npcap.com"
    )


# ─────────────────────────────────────────────────────────────────────────
# Structured event types handed to downstream detection modules
# ─────────────────────────────────────────────────────────────────────────
@dataclass
class DNSEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    query_name: str
    query_type: int


@dataclass
class HTTPEvent:
    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    method: Optional[str]
    host: Optional[str]
    path: Optional[str]
    user_agent: Optional[str]
    raw_header_bytes: int


# ─────────────────────────────────────────────────────────────────────────
# Bounded, drop-oldest queue — prioritizes "keep up with now" over
# "process everything with lag", standard for real-time IDS sensors
# ─────────────────────────────────────────────────────────────────────────
class BoundedDropOldestQueue(queue.Queue):
    def put_dropping(self, item) -> None:
        try:
            self.put_nowait(item)
        except queue.Full:
            try:
                self.get_nowait()  # evict oldest to make room
            except queue.Empty:
                pass
            try:
                self.put_nowait(item)
            except queue.Full:
                pass  # extreme burst — drop this one too, don't block capture


# Cleartext HTTP/1.x request parsing (best-effort; TLS traffic is
# intentionally NOT decrypted — see README for the JA3/SNI-based roadmap)
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ")
_HOST_RE = re.compile(rb"Host:\s*([^\r\n]+)", re.IGNORECASE)
_UA_RE = re.compile(rb"User-Agent:\s*([^\r\n]+)", re.IGNORECASE)
_REQUEST_LINE_RE = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS) (\S+) HTTP/1")


class PacketCaptureCore:
    """
    Orchestrates capture -> parse -> dispatch.

        core = PacketCaptureCore(on_dns=handle_dns, on_http=handle_http)
        core.start()
        ...
        core.stop()
    """

    def __init__(
        self,
        iface: Optional[str] = None,
        bpf_filter: str = "udp port 53 or tcp port 80",
        on_dns: Optional[Callable[[DNSEvent], None]] = None,
        on_http: Optional[Callable[[HTTPEvent], None]] = None,
        worker_threads: int = 4,
        raw_queue_size: int = 5000,
    ) -> None:
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.on_dns = on_dns
        self.on_http = on_http
        self.worker_threads = worker_threads

        self._raw_queue: BoundedDropOldestQueue = BoundedDropOldestQueue(maxsize=raw_queue_size)
        self._stop_event = threading.Event()
        self._capture_thread: Optional[threading.Thread] = None
        self._worker_pool: List[threading.Thread] = []

        # Live metrics — exposed for the Rich dashboard (Phase 2+)
        self.packets_captured = 0
        self.packets_parsed = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        self._stop_event.clear()
        self._capture_thread = threading.Thread(
            target=self._capture_loop, name="beaconsentry-capture", daemon=True
        )
        self._capture_thread.start()

        for i in range(self.worker_threads):
            t = threading.Thread(
                target=self._worker_loop, name=f"beaconsentry-worker-{i}", daemon=True
            )
            t.start()
            self._worker_pool.append(t)

        logger.info(
            "PacketCaptureCore started iface=%s filter=%r workers=%d",
            self.iface or "default", self.bpf_filter, self.worker_threads,
        )

    def stop(self) -> None:
        self._stop_event.set()
        logger.info("PacketCaptureCore stopping...")

    # ------------------------------------------------------------------ #
    # Capture thread — MUST stay microsecond-thin (see module docstring)
    # ------------------------------------------------------------------ #
    def _capture_loop(self) -> None:
        def _on_packet(pkt) -> None:
            if self._stop_event.is_set():
                return
            with self._lock:
                self.packets_captured += 1
            self._raw_queue.put_dropping((time.time(), bytes(pkt)))

        sniff(
            iface=self.iface,
            filter=self.bpf_filter,
            prn=_on_packet,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )

    # ------------------------------------------------------------------ #
    # Worker threads — all real parsing happens here, off the hot path
    # ------------------------------------------------------------------ #
    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                ts, raw_bytes = self._raw_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            try:
                # Try Ethernet framing first (most live captures), fall
                # back to raw IP (e.g. loopback / some tunnel interfaces)
                is_ipv4_or_ipv6_ethertype = raw_bytes[12:14] in (b"\x08\x00", b"\x86\xdd")
                pkt = Ether(raw_bytes) if is_ipv4_or_ipv6_ethertype else IP(raw_bytes)
                self._dispatch(ts, pkt)
                with self._lock:
                    self.packets_parsed += 1
            except Exception:
                logger.exception("parser error on packet")

    def _dispatch(self, ts: float, pkt) -> None:
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            self._handle_dns(ts, pkt)
        elif pkt.haslayer(TCP) and pkt.haslayer(Raw):
            self._handle_http(ts, pkt)

    def _handle_dns(self, ts: float, pkt) -> None:
        dns = pkt.getlayer(DNS)
        if dns.qr != 0:
            return  # response, not a query — tunneling detection cares about queries
        qname = dns[DNSQR].qname.decode(errors="ignore").rstrip(".")
        ip_layer = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        event = DNSEvent(
            timestamp=ts,
            src_ip=ip_layer.src if ip_layer else "?",
            dst_ip=ip_layer.dst if ip_layer else "?",
            query_name=qname,
            query_type=dns[DNSQR].qtype,
        )
        if self.on_dns:
            self.on_dns(event)

    def _handle_http(self, ts: float, pkt) -> None:
        payload: bytes = bytes(pkt[Raw].load)
        if not payload.startswith(_HTTP_METHODS):
            return  # not a cleartext HTTP request line — likely TLS, skip

        match = _REQUEST_LINE_RE.match(payload)
        method = match.group(1).decode() if match else None
        path = match.group(2).decode(errors="ignore") if match else None

        host_match = _HOST_RE.search(payload)
        host = host_match.group(1).decode(errors="ignore").strip() if host_match else None

        ua_match = _UA_RE.search(payload)
        user_agent = ua_match.group(1).decode(errors="ignore").strip() if ua_match else None

        ip_layer = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        event = HTTPEvent(
            timestamp=ts,
            src_ip=ip_layer.src if ip_layer else "?",
            dst_ip=ip_layer.dst if ip_layer else "?",
            dst_port=pkt[TCP].dport,
            method=method,
            host=host,
            path=path,
            user_agent=user_agent,
            raw_header_bytes=len(payload),
        )
        if self.on_http:
            self.on_http(event)

    def stats(self) -> dict:
        with self._lock:
            return {
                "captured": self.packets_captured,
                "parsed": self.packets_parsed,
                "queue_depth": self._raw_queue.qsize(),
            }


# ─────────────────────────────────────────────────────────────────────────
# Async bridge — lets an asyncio pipeline (e.g. an async Rich dashboard
# loop, or async ML inference) `await queue.get()` instead of touching
# threads directly. Bridges thread -> loop safely via call_soon_threadsafe.
# ─────────────────────────────────────────────────────────────────────────
class AsyncBridge:
    def __init__(self, loop: Optional[asyncio.AbstractEventLoop] = None, maxsize: int = 5000) -> None:
        self.loop = loop or asyncio.get_event_loop()
        self.dns_queue: "asyncio.Queue[DNSEvent]" = asyncio.Queue(maxsize=maxsize)
        self.http_queue: "asyncio.Queue[HTTPEvent]" = asyncio.Queue(maxsize=maxsize)

    def on_dns(self, event: DNSEvent) -> None:
        # Called from a WORKER THREAD — must hand off to the loop safely
        self.loop.call_soon_threadsafe(self._put_dropping, self.dns_queue, event)

    def on_http(self, event: HTTPEvent) -> None:
        self.loop.call_soon_threadsafe(self._put_dropping, self.http_queue, event)

    @staticmethod
    def _put_dropping(q: "asyncio.Queue", item) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                pass


# ─────────────────────────────────────────────────────────────────────────
# Example wiring (not run automatically — see README Quickstart)
# ─────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    from entropy_engine import DNSEntropyEngine

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    engine = DNSEntropyEngine()

    def handle_dns(event: DNSEvent) -> None:
        alert = engine.analyze_query(event.query_name, src_ip=event.src_ip, timestamp=event.timestamp)
        if alert:
            print(f"[{alert.severity.value}] {alert.query} :: {alert.reason} :: {alert.mitre_ttp}")

    core = PacketCaptureCore(on_dns=handle_dns)
    print("BeaconSentry capture core starting — requires root/CAP_NET_RAW. Ctrl+C to stop.")
    try:
        core.start()
        while True:
            time.sleep(5)
            print("stats:", core.stats())
    except (KeyboardInterrupt, PermissionError) as e:
        print(f"\nStopping ({e.__class__.__name__}). "
              f"If PermissionError: re-run with sudo / CAP_NET_RAW.", file=sys.stderr)
        core.stop()
