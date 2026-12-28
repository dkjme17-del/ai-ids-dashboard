"""Flow Meter & PCAP Ingestion for AI-IDS.

Converts raw network packets (from PCAP captures or live sockets) into bidirectional
flows and extracts the exact 69 statistical features required by the XGBoost model.
Zero external dependencies (uses standard struct + numpy).
"""
from __future__ import annotations

import math
import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Generator

import numpy as np


@dataclass(slots=True)
class PacketInfo:
    timestamp: float          # seconds (float with microsecond precision)
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int             # 6 = TCP, 17 = UDP, 1 = ICMP
    total_len: int            # IP total length
    header_len: int           # IP header + L4 header length
    payload_len: int
    tcp_flags: int = 0        # bitmask: FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32, ECE=64, CWR=128
    win_size: int = 0         # TCP window size


class Flow:
    """Represents a bidirectional flow between two endpoints."""

    __slots__ = (
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "start_time", "last_time",
        "fwd_times", "fwd_lens", "fwd_headers", "fwd_flags",
        "bwd_times", "bwd_lens", "bwd_headers", "bwd_flags",
        "init_win_fwd", "init_win_bwd", "act_data_fwd",
    )

    def __init__(self, pkt: PacketInfo) -> None:
        self.src_ip = pkt.src_ip
        self.dst_ip = pkt.dst_ip
        self.src_port = pkt.src_port
        self.dst_port = pkt.dst_port
        self.protocol = pkt.protocol
        self.start_time = pkt.timestamp
        self.last_time = pkt.timestamp

        self.fwd_times: list[float] = [pkt.timestamp]
        self.fwd_lens: list[int] = [pkt.total_len]
        self.fwd_headers: list[int] = [pkt.header_len]
        self.fwd_flags: list[int] = [pkt.tcp_flags]

        self.bwd_times: list[float] = []
        self.bwd_lens: list[int] = []
        self.bwd_headers: list[int] = []
        self.bwd_flags: list[int] = []

        self.init_win_fwd: int = pkt.win_size
        self.init_win_bwd: int = 0
        self.act_data_fwd: int = 1 if pkt.payload_len > 0 else 0

    def add_packet(self, pkt: PacketInfo, is_forward: bool) -> None:
        self.last_time = max(self.last_time, pkt.timestamp)
        if is_forward:
            self.fwd_times.append(pkt.timestamp)
            self.fwd_lens.append(pkt.total_len)
            self.fwd_headers.append(pkt.header_len)
            self.fwd_flags.append(pkt.tcp_flags)
            if pkt.payload_len > 0:
                self.act_data_fwd += 1
            if self.init_win_fwd == 0:
                self.init_win_fwd = pkt.win_size
        else:
            self.bwd_times.append(pkt.timestamp)
            self.bwd_lens.append(pkt.total_len)
            self.bwd_headers.append(pkt.header_len)
            self.bwd_flags.append(pkt.tcp_flags)
            if self.init_win_bwd == 0:
                self.init_win_bwd = pkt.win_size

    @staticmethod
    def _stats(arr: list[float | int]) -> tuple[float, float, float, float, float]:
        """Returns (min, max, mean, std, variance)."""
        if not arr:
            return 0.0, 0.0, 0.0, 0.0, 0.0
        n = len(arr)
        min_v = float(min(arr))
        max_v = float(max(arr))
        mean_v = float(sum(arr)) / n
        if n > 1:
            var_v = sum((x - mean_v) ** 2 for x in arr) / (n - 1)
            std_v = math.sqrt(max(0.0, var_v))
        else:
            var_v, std_v = 0.0, 0.0
        return min_v, max_v, mean_v, std_v, var_v

    @staticmethod
    def _iats(times: list[float]) -> list[float]:
        """Inter-arrival times in microseconds."""
        if len(times) < 2:
            return []
        sorted_t = sorted(times)
        return [(sorted_t[i] - sorted_t[i - 1]) * 1_000_000.0 for i in range(1, len(sorted_t))]

    def extract_features(self) -> dict[str, float]:
        """Calculates flow features matching CICFlowMeter definitions."""
        duration_us = max(1.0, (self.last_time - self.start_time) * 1_000_000.0)
        duration_s = duration_us / 1_000_000.0

        all_lens = self.fwd_lens + self.bwd_lens
        all_times = sorted(self.fwd_times + self.bwd_times)

        tot_fwd_pkts = len(self.fwd_lens)
        tot_bwd_pkts = len(self.bwd_lens)
        tot_fwd_bytes = sum(self.fwd_lens)
        tot_bwd_bytes = sum(self.bwd_lens)
        tot_bytes = tot_fwd_bytes + tot_bwd_bytes
        tot_pkts = tot_fwd_pkts + tot_bwd_pkts

        fwd_min, fwd_max, fwd_mean, fwd_std, _ = self._stats(self.fwd_lens)
        bwd_min, bwd_max, bwd_mean, bwd_std, _ = self._stats(self.bwd_lens)
        pkt_min, pkt_max, pkt_mean, pkt_std, pkt_var = self._stats(all_lens)

        flow_iats = self._iats(all_times)
        fwd_iats = self._iats(self.fwd_times)
        bwd_iats = self._iats(self.bwd_times)

        f_iat_min, f_iat_max, f_iat_mean, f_iat_std, _ = self._stats(flow_iats)
        fwd_iat_min, fwd_iat_max, fwd_iat_mean, fwd_iat_std, _ = self._stats(fwd_iats)
        bwd_iat_min, bwd_iat_max, bwd_iat_mean, bwd_iat_std, _ = self._stats(bwd_iats)

        all_flags = self.fwd_flags + self.bwd_flags
        fin_count = sum(1 for f in all_flags if f & 0x01)
        syn_count = sum(1 for f in all_flags if f & 0x02)
        rst_count = sum(1 for f in all_flags if f & 0x04)
        psh_count = sum(1 for f in all_flags if f & 0x08)
        ack_count = sum(1 for f in all_flags if f & 0x10)
        urg_count = sum(1 for f in all_flags if f & 0x20)
        ece_count = sum(1 for f in all_flags if f & 0x40)
        cwe_count = sum(1 for f in all_flags if f & 0x80)

        fwd_psh = sum(1 for f in self.fwd_flags if f & 0x08)
        fwd_urg = sum(1 for f in self.fwd_flags if f & 0x20)

        down_up_ratio = (tot_bwd_pkts / tot_fwd_pkts) if tot_fwd_pkts > 0 else 0.0
        avg_pkt_size = (tot_bytes / tot_pkts) if tot_pkts > 0 else 0.0

        min_seg_size_fwd = min(self.fwd_headers) if self.fwd_headers else 20.0

        # Active & Idle periods (1 second inactivity threshold)
        idle_thresh = 1_000_000.0  # 1s in us
        idles = [iat for iat in flow_iats if iat >= idle_thresh]
        actives = [iat for iat in flow_iats if iat < idle_thresh]
        idle_min, idle_max, idle_mean, idle_std, _ = self._stats(idles)
        act_min, act_max, act_mean, act_std, _ = self._stats(actives)

        return {
            "destination_port": float(self.dst_port),
            "flow_duration": float(duration_us),
            "total_fwd_packets": float(tot_fwd_pkts),
            "total_backward_packets": float(tot_bwd_pkts),
            "total_length_of_fwd_packets": float(tot_fwd_bytes),
            "total_length_of_bwd_packets": float(tot_bwd_bytes),
            "fwd_packet_length_max": float(fwd_max),
            "fwd_packet_length_min": float(fwd_min),
            "fwd_packet_length_mean": float(fwd_mean),
            "fwd_packet_length_std": float(fwd_std),
            "bwd_packet_length_max": float(bwd_max),
            "bwd_packet_length_min": float(bwd_min),
            "bwd_packet_length_mean": float(bwd_mean),
            "bwd_packet_length_std": float(bwd_std),
            "flow_bytes_s": float(tot_bytes / duration_s),
            "flow_packets_s": float(tot_pkts / duration_s),
            "flow_iat_mean": float(f_iat_mean),
            "flow_iat_std": float(f_iat_std),
            "flow_iat_max": float(f_iat_max),
            "flow_iat_min": float(f_iat_min),
            "fwd_iat_total": float(sum(fwd_iats)),
            "fwd_iat_mean": float(fwd_iat_mean),
            "fwd_iat_std": float(fwd_iat_std),
            "fwd_iat_max": float(fwd_iat_max),
            "fwd_iat_min": float(fwd_iat_min),
            "bwd_iat_total": float(sum(bwd_iats)),
            "bwd_iat_mean": float(bwd_iat_mean),
            "bwd_iat_std": float(bwd_iat_std),
            "bwd_iat_max": float(bwd_iat_max),
            "bwd_iat_min": float(bwd_iat_min),
            "fwd_psh_flags": float(fwd_psh),
            "fwd_urg_flags": float(fwd_urg),
            "fwd_header_length": float(sum(self.fwd_headers)),
            "bwd_header_length": float(sum(self.bwd_headers)),
            "fwd_packets_s": float(tot_fwd_pkts / duration_s),
            "bwd_packets_s": float(tot_bwd_pkts / duration_s),
            "min_packet_length": float(pkt_min),
            "max_packet_length": float(pkt_max),
            "packet_length_mean": float(pkt_mean),
            "packet_length_std": float(pkt_std),
            "packet_length_variance": float(pkt_var),
            "fin_flag_count": float(fin_count),
            "syn_flag_count": float(syn_count),
            "rst_flag_count": float(rst_count),
            "psh_flag_count": float(psh_count),
            "ack_flag_count": float(ack_count),
            "urg_flag_count": float(urg_count),
            "cwe_flag_count": float(cwe_count),
            "ece_flag_count": float(ece_count),
            "down_up_ratio": float(down_up_ratio),
            "average_packet_size": float(avg_pkt_size),
            "avg_fwd_segment_size": float(fwd_mean),
            "avg_bwd_segment_size": float(bwd_mean),
            "subflow_fwd_packets": float(tot_fwd_pkts),
            "subflow_fwd_bytes": float(tot_fwd_bytes),
            "subflow_bwd_packets": float(tot_bwd_pkts),
            "subflow_bwd_bytes": float(tot_bwd_bytes),
            "init_win_bytes_forward": float(self.init_win_fwd),
            "init_win_bytes_backward": float(self.init_win_bwd),
            "act_data_pkt_fwd": float(self.act_data_fwd),
            "min_seg_size_forward": float(min_seg_size_fwd),
            "active_mean": float(act_mean),
            "active_std": float(act_std),
            "active_max": float(act_max),
            "active_min": float(act_min),
            "idle_mean": float(idle_mean),
            "idle_std": float(idle_std),
            "idle_max": float(idle_max),
            "idle_min": float(idle_min),
        }

    def to_feature_vector(self, feature_names: list[str]) -> np.ndarray:
        feats = self.extract_features()
        vector = np.array([feats.get(name, 0.0) for name in feature_names], dtype=np.float32)
        # Ensure finite values (replace inf/nan with 0.0)
        vector[~np.isfinite(vector)] = 0.0
        return vector

    @property
    def is_orphan_tcp_teardown(self) -> bool:
        """True when a capture window only caught the trailing FIN/ACK close of an existing TCP flow."""
        if self.protocol != 6:
            return False
        total_pkts = len(self.fwd_lens) + len(self.bwd_lens)
        if total_pkts > 3:
            return False
        all_flags = self.fwd_flags + self.bwd_flags
        # Never filter SYN, RST, PSH or URG packets (preserves all port scans & active probes)
        if any(f & (0x02 | 0x04 | 0x08 | 0x20) for f in all_flags):
            return False
        max_len = max(self.fwd_lens + self.bwd_lens, default=0)
        return max_len <= 80 and any(f & (0x01 | 0x10) for f in all_flags)


class PcapReader:
    """Reads classic PCAP binary files (.pcap) without external dependencies."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def read_packets(self) -> Generator[PacketInfo, None, None]:
        with open(self.path, "rb") as f:
            header = f.read(24)
            if len(header) < 24:
                raise ValueError("Fichier PCAP invalide ou tronqué (en-tête < 24 octets)")
            magic = header[:4]
            if magic == b"\x0a\x0d\x0d\x0a":
                raise ValueError(
                    "Format PCAPNG détecté : exportez la capture au format PCAP classique (.pcap)"
                )
            if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
                endian = ">"
                nano = magic == b"\xa1\xb2\x3c\x4d"
            elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
                endian = "<"
                nano = magic == b"\x4d\x3c\xb2\xa1"
            else:
                raise ValueError(f"Fichier PCAP non reconnu (magic: {magic.hex()})")

            link_type = struct.unpack(f"{endian}I", header[20:24])[0]
            # LinkType 1 = LINKTYPE_ETHERNET, 113 = LINKTYPE_LINUX_SLL (cooked)
            eth_offset = 14 if link_type == 1 else (16 if link_type == 113 else 14)

            while True:
                pkt_hdr = f.read(16)
                if len(pkt_hdr) < 16:
                    break
                ts_sec, ts_subsec, caplen, _ = struct.unpack(f"{endian}IIII", pkt_hdr)
                ts = float(ts_sec) + (float(ts_subsec) / (1e9 if nano else 1e6))
                raw_pkt = f.read(caplen)
                if len(raw_pkt) < eth_offset + 20:
                    continue

                # Parse IPv4 Header
                ip_data = raw_pkt[eth_offset:]
                version_ihl = ip_data[0]
                version = version_ihl >> 4
                if version != 4:
                    continue
                ihl = (version_ihl & 0x0F) * 4
                if len(ip_data) < ihl:
                    continue

                total_len, _, _, ttl, proto = struct.unpack("!HHHBB", ip_data[2:10])
                src_ip = socket.inet_ntoa(ip_data[12:16])
                dst_ip = socket.inet_ntoa(ip_data[16:20])

                l4_data = ip_data[ihl:]
                src_port, dst_port, tcp_flags, win_size, l4_hdr_len = 0, 0, 0, 0, 0

                if proto == 6 and len(l4_data) >= 20:  # TCP
                    src_port, dst_port, _, _, offset_flags, win_size = struct.unpack("!HHIIHH", l4_data[:16])
                    l4_hdr_len = ((offset_flags >> 12) & 0x0F) * 4
                    tcp_flags = offset_flags & 0x01FF
                elif proto == 17 and len(l4_data) >= 8:  # UDP
                    src_port, dst_port, ulen, _ = struct.unpack("!HHHH", l4_data[:8])
                    l4_hdr_len = 8
                elif proto == 1:  # ICMP
                    l4_hdr_len = 8

                payload_len = max(0, total_len - ihl - l4_hdr_len)
                yield PacketInfo(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=proto,
                    total_len=total_len,
                    header_len=ihl + l4_hdr_len,
                    payload_len=payload_len,
                    tcp_flags=tcp_flags,
                    win_size=win_size,
                )


class FlowAggregator:
    """Aggregates a stream of packets into active flows with timeout management."""

    def __init__(self, flow_timeout_s: float = 15.0) -> None:
        self.flow_timeout_s = flow_timeout_s
        self.active_flows: dict[tuple, Flow] = {}

    def _key(self, pkt: PacketInfo) -> tuple[tuple, bool]:
        fwd_key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol)
        bwd_key = (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, pkt.protocol)
        if fwd_key in self.active_flows:
            return fwd_key, True
        if bwd_key in self.active_flows:
            return bwd_key, False
        return fwd_key, True

    def process_packet(self, pkt: PacketInfo) -> list[Flow]:
        """Ingests a packet and returns any expired/terminated flows."""
        expired: list[Flow] = []
        now = pkt.timestamp

        # Check for expired flows
        keys_to_remove = [
            k for k, flow in self.active_flows.items()
            if (now - flow.last_time) >= self.flow_timeout_s
        ]
        for k in keys_to_remove:
            expired.append(self.active_flows.pop(k))

        key, is_forward = self._key(pkt)
        flow = self.active_flows.get(key)
        if flow is None:
            flow = Flow(pkt)
            self.active_flows[key] = flow
        else:
            flow.add_packet(pkt, is_forward)

        # TCP FIN or RST closes the flow immediately
        if pkt.protocol == 6 and (pkt.tcp_flags & 0x05):
            self.active_flows.pop(key, None)
            expired.append(flow)

        return expired

    def flush(self) -> list[Flow]:
        """Flushes all remaining active flows."""
        flows = list(self.active_flows.values())
        self.active_flows.clear()
        return flows
