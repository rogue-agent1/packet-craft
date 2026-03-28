#!/usr/bin/env python3
"""packet_craft - Craft and inspect TCP/IP packet headers."""
import argparse, struct, sys

def ip_checksum(header):
    if len(header) % 2: header += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(header)//2), header))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF

def build_ip(src, dst, payload_len, proto=6):
    ver_ihl = (4 << 4) | 5
    total = 20 + payload_len
    header = struct.pack("!BBHHHBBH4s4s", ver_ihl, 0, total, 54321, 0x4000, 64, proto, 0,
                         bytes(int(x) for x in src.split(".")),
                         bytes(int(x) for x in dst.split(".")))
    cs = ip_checksum(header)
    header = header[:10] + struct.pack("!H", cs) + header[12:]
    return header

def build_tcp(sport, dport, seq=0, ack=0, flags=0x02):
    offset = (5 << 4)
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset, flags, 65535, 0, 0)
    return header

def inspect_ip(data):
    ver = (data[0] >> 4); ihl = (data[0] & 0xF) * 4
    total = struct.unpack("!H", data[2:4])[0]
    proto = data[9]
    src = ".".join(str(b) for b in data[12:16])
    dst = ".".join(str(b) for b in data[16:20])
    print(f"IP: v{ver} len={total} proto={proto} {src} -> {dst}")
    return ihl

def inspect_tcp(data):
    sport, dport, seq, ack = struct.unpack("!HHII", data[:12])
    flags = data[13]
    flag_str = ""
    if flags & 0x02: flag_str += "SYN "
    if flags & 0x10: flag_str += "ACK "
    if flags & 0x01: flag_str += "FIN "
    if flags & 0x04: flag_str += "RST "
    if flags & 0x08: flag_str += "PSH "
    print(f"TCP: {sport} -> {dport} seq={seq} ack={ack} [{flag_str.strip()}]")

def main():
    p = argparse.ArgumentParser(description="Packet crafter/inspector")
    sub = p.add_subparsers(dest="cmd")
    b = sub.add_parser("build"); b.add_argument("--src",default="10.0.0.1"); b.add_argument("--dst",default="10.0.0.2")
    b.add_argument("--sport",type=int,default=12345); b.add_argument("--dport",type=int,default=80)
    b.add_argument("--flags",default="SYN"); b.add_argument("-o","--output")
    i = sub.add_parser("inspect"); i.add_argument("file")
    a = p.parse_args()
    if a.cmd == "build":
        flag_map = {"SYN":0x02,"ACK":0x10,"FIN":0x01,"RST":0x04,"PSH":0x08}
        flags = 0
        for f in a.flags.split(","): flags |= flag_map.get(f.strip().upper(), 0)
        tcp = build_tcp(a.sport, a.dport, flags=flags)
        ip = build_ip(a.src, a.dst, len(tcp))
        packet = ip + tcp
        if a.output:
            with open(a.output, "wb") as f: f.write(packet)
            print(f"Wrote {len(packet)} bytes to {a.output}")
        else:
            print(f"Packet ({len(packet)} bytes): {packet.hex()}")
        inspect_ip(ip); inspect_tcp(tcp)
    elif a.cmd == "inspect":
        with open(a.file, "rb") as f: data = f.read()
        off = inspect_ip(data)
        if data[9] == 6: inspect_tcp(data[off:])
    else: p.print_help()

if __name__ == "__main__": main()
