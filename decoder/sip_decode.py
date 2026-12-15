#!/usr/bin/env python3
"""
Décodeur SIP autonome pour fichiers .pcap / .pcapng.
Aucune dépendance externe (pas besoin de tshark ni de scapy).

Usage : python sip_decode.py <fichier.pcap> [sortie.json]
Sans fichier de sortie, le JSON est écrit sur la sortie standard.

Gère : pcap (µs et ns, little/big endian), pcapng,
liens Ethernet (+ VLAN), Linux cooked v1/v2, Raw IP, Loopback,
IPv4 (avec réassemblage des fragments), IPv6, UDP et TCP.
"""
import json
import struct
import sys

SIP_METHODS = (
    "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "REGISTER", "PRACK",
    "UPDATE", "INFO", "SUBSCRIBE", "NOTIFY", "REFER", "MESSAGE", "PUBLISH",
)

# Formes compactes des en-têtes SIP (RFC 3261 §7.3.3)
COMPACT = {
    "i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact",
    "l": "content-length", "c": "content-type", "e": "content-encoding",
    "k": "supported", "s": "subject", "o": "event", "r": "refer-to",
}

RAW_LIMIT = 12000  # taille max du message brut conservé dans le JSON


# --------------------------------------------------------------------------
# Lecture des fichiers de capture
# --------------------------------------------------------------------------

def read_capture(path):
    """Renvoie (linktypes, générateur de (n°trame, timestamp, linktype, data))."""
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 24:
        raise ValueError("Fichier trop court pour être une capture.")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data)
    return _read_pcap(data)


def _read_pcap(data):
    magic_le = struct.unpack("<I", data[:4])[0]
    magic_be = struct.unpack(">I", data[:4])[0]
    if magic_le in (0xA1B2C3D4, 0xA1B23C4D):
        endian, magic = "<", magic_le
    elif magic_be in (0xA1B2C3D4, 0xA1B23C4D):
        endian, magic = ">", magic_be
    else:
        raise ValueError("Format non reconnu (ni pcap ni pcapng).")
    divisor = 1e9 if magic == 0xA1B23C4D else 1e6
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF

    def gen():
        off, n = 24, 0
        while off + 16 <= len(data):
            sec, frac, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
            off += 16
            pkt = data[off:off + incl]
            off += incl
            n += 1
            yield n, sec + frac / divisor, linktype, pkt

    return [linktype], gen()


def _read_pcapng(data):
    interfaces = []  # liste de (linktype, résolution)
    endian = "<"

    def gen():
        nonlocal endian
        off, n = 0, 0
        while off + 12 <= len(data):
            btype = struct.unpack(endian + "I", data[off:off + 4])[0]
            if btype == 0x0A0D0D0A:  # Section Header Block
                bom = data[off + 8:off + 12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(endian + "I", data[off + 4:off + 8])[0]
            if blen < 12 or off + blen > len(data):
                break
            body = data[off + 8:off + blen - 4]
            if btype == 0x0A0D0D0A:
                interfaces.clear()
            elif btype == 1:  # Interface Description Block
                lt = struct.unpack(endian + "H", body[:2])[0]
                res = 1e6
                opt = 8
                while opt + 4 <= len(body):
                    code, olen = struct.unpack(endian + "HH", body[opt:opt + 4])
                    if code == 0:
                        break
                    if code == 9 and olen >= 1:  # if_tsresol
                        v = body[opt + 4]
                        res = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
                    opt += 4 + ((olen + 3) & ~3)
                interfaces.append((lt, res))
            elif btype == 6:  # Enhanced Packet Block
                iface, th, tl, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
                lt, res = interfaces[iface] if iface < len(interfaces) else (1, 1e6)
                n += 1
                yield n, ((th << 32) | tl) / res, lt, body[20:20 + cap]
            elif btype == 3:  # Simple Packet Block
                lt, res = interfaces[0] if interfaces else (1, 1e6)
                n += 1
                yield n, 0.0, lt, body[4:]
            off += blen

    return interfaces, gen()


# --------------------------------------------------------------------------
# Décapsulation couche 2 -> couche 4
# --------------------------------------------------------------------------

def l2_to_l3(linktype, pkt):
    """Renvoie (ethertype, données IP) ou (None, None)."""
    if linktype == 1:  # Ethernet
        if len(pkt) < 14:
            return None, None
        etype = struct.unpack(">H", pkt[12:14])[0]
        off = 14
        while etype in (0x8100, 0x88A8, 0x9100) and len(pkt) >= off + 4:
            etype = struct.unpack(">H", pkt[off + 2:off + 4])[0]
            off += 4
        return etype, pkt[off:]
    if linktype == 113:  # Linux cooked capture v1
        return struct.unpack(">H", pkt[14:16])[0], pkt[16:]
    if linktype == 276:  # Linux cooked capture v2
        return struct.unpack(">H", pkt[0:2])[0], pkt[20:]
    if linktype in (101, 12, 14, 228, 229):  # Raw IP
        if not pkt:
            return None, None
        ver = pkt[0] >> 4
        return (0x0800 if ver == 4 else 0x86DD), pkt
    if linktype == 0:  # BSD loopback
        ver = pkt[4] >> 4 if len(pkt) > 4 else 0
        return (0x0800 if ver == 4 else 0x86DD), pkt[4:]
    return None, None


class Ipv4Reassembler:
    def __init__(self):
        self.pending = {}

    def feed(self, key, offset, more, payload):
        frags = self.pending.setdefault(key, {})
        frags[offset] = (payload, more)
        # Le datagramme est complet si on a le dernier fragment et aucun trou
        last = [o for o, (_p, m) in frags.items() if not m]
        if not last:
            return None
        expected, buf = 0, b""
        for o in sorted(frags):
            if o != expected:
                return None
            p, _m = frags[o]
            buf += p
            expected += len(p)
        del self.pending[key]
        return buf


def l3_to_l4(etype, ip, reasm):
    """Renvoie (src, dst, proto, données L4) ou None."""
    if etype == 0x0800 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        ident = struct.unpack(">H", ip[4:6])[0]
        flags_frag = struct.unpack(">H", ip[6:8])[0]
        more = bool(flags_frag & 0x2000)
        frag_off = (flags_frag & 0x1FFF) * 8
        proto = ip[9]
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        payload = ip[ihl:total] if total >= ihl and total <= len(ip) else ip[ihl:]
        if more or frag_off:
            payload = reasm.feed((src, dst, ident, proto), frag_off, more, payload)
            if payload is None:
                return None
        return src, dst, proto, payload
    if etype == 0x86DD and len(ip) >= 40:
        nxt = ip[6]
        src = _ipv6(ip[8:24])
        dst = _ipv6(ip[24:40])
        off = 40
        # Saut des en-têtes d'extension courants
        while nxt in (0, 43, 60) and len(ip) >= off + 8:
            nxt, hlen = ip[off], (ip[off + 1] + 1) * 8
            off += hlen
        return src, dst, nxt, ip[off:]
    return None


def _ipv6(b):
    groups = [format(struct.unpack(">H", b[i:i + 2])[0], "x") for i in range(0, 16, 2)]
    return ":".join(groups)


# --------------------------------------------------------------------------
# Analyse SIP
# --------------------------------------------------------------------------

def looks_like_sip(payload):
    head = payload[:16]
    if head.startswith(b"SIP/2.0 "):
        return True
    for m in SIP_METHODS:
        if head.startswith(m.encode() + b" "):
            return True
    return False


def split_sip_stream(payload):
    """Découpe un segment TCP pouvant contenir plusieurs messages SIP."""
    out = []
    while payload and looks_like_sip(payload):
        sep = payload.find(b"\r\n\r\n")
        if sep < 0:
            out.append(payload)
            break
        head = payload[:sep].decode("latin-1")
        clen = 0
        for line in head.split("\r\n")[1:]:
            name, _, val = line.partition(":")
            name = name.strip().lower()
            if name in ("content-length", "l"):
                try:
                    clen = int(val.strip())
                except ValueError:
                    clen = 0
        end = sep + 4 + clen
        out.append(payload[:end])
        payload = payload[end:]
    return out


def _user_part(value):
    """Extrait la partie utilisateur d'un From/To/PAI (sip:user@host ou tel:num)."""
    v = value
    if "<" in v and ">" in v:
        v = v[v.index("<") + 1:v.index(">")]
    v = v.strip()
    for scheme in ("sips:", "sip:", "tel:"):
        if v.lower().startswith(scheme):
            v = v[len(scheme):]
            break
    v = v.split("@")[0].split(";")[0]
    return v


def _tag(value):
    for part in value.split(";")[1:]:
        k, _, val = part.partition("=")
        if k.strip().lower() == "tag":
            return val.strip()
    return ""


def parse_sdp(body):
    sdp = {"conn_ip": "", "media": []}
    rtpmap = {}
    current = None
    for line in body.splitlines():
        line = line.strip()
        if len(line) < 2 or line[1] != "=":
            continue
        k, v = line[0], line[2:]
        if k == "c":
            parts = v.split()
            if len(parts) >= 3:
                if current is None:
                    sdp["conn_ip"] = parts[2]
                else:
                    current["conn_ip"] = parts[2]
        elif k == "m":
            parts = v.split()
            current = {
                "type": parts[0] if parts else "",
                "port": parts[1] if len(parts) > 1 else "",
                "formats": parts[3:],
                "direction": "",
            }
            sdp["media"].append(current)
        elif k == "a":
            if v.startswith("rtpmap:"):
                pt, _, enc = v[7:].partition(" ")
                rtpmap[pt.strip()] = enc.strip()
            elif v in ("sendrecv", "sendonly", "recvonly", "inactive") and current is not None:
                current["direction"] = v
    for m in sdp["media"]:
        m["codecs"] = [rtpmap.get(f, _STATIC_PT.get(f, f)) for f in m["formats"]]
    return sdp


_STATIC_PT = {"0": "PCMU/8000", "3": "GSM/8000", "4": "G723/8000",
              "8": "PCMA/8000", "9": "G722/8000", "18": "G729/8000"}


def parse_sip(raw):
    text = raw.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    if not _:
        head, _, body = text.partition("\n\n")
    lines = head.replace("\r\n", "\n").split("\n")
    first = lines[0].strip()
    msg = {"start_line": first}

    if first.startswith("SIP/2.0"):
        parts = first.split(" ", 2)
        msg["is_request"] = False
        msg["status"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        msg["reason_phrase"] = parts[2] if len(parts) > 2 else ""
        msg["method"] = ""
        msg["uri"] = ""
    else:
        parts = first.split(" ")
        msg["is_request"] = True
        msg["method"] = parts[0]
        msg["uri"] = parts[1] if len(parts) > 1 else ""
        msg["status"] = 0
        msg["reason_phrase"] = ""

    headers = {}
    for line in lines[1:]:
        if not line or line[0] in " \t":  # lignes repliées ignorées
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        name = COMPACT.get(name, name)
        headers.setdefault(name, []).append(value.strip())

    def h(name):
        return headers.get(name, [""])[0]

    cseq = h("cseq").split()
    msg["call_id"] = h("call-id")
    msg["cseq_num"] = int(cseq[0]) if cseq and cseq[0].isdigit() else 0
    msg["cseq_method"] = cseq[1] if len(cseq) > 1 else ""
    msg["from_user"] = _user_part(h("from"))
    msg["to_user"] = _user_part(h("to"))
    msg["from_tag"] = _tag(h("from"))
    msg["to_tag"] = _tag(h("to"))
    msg["pai"] = _user_part(h("p-asserted-identity")) if h("p-asserted-identity") else ""
    msg["user_agent"] = h("user-agent") or h("server")
    msg["reason_header"] = "; ".join(headers.get("reason", []))
    msg["warning"] = h("warning")
    msg["diversion"] = _user_part(h("diversion")) if h("diversion") else ""
    msg["content_type"] = h("content-type").lower()
    msg["has_sdp"] = "application/sdp" in msg["content_type"] and bool(body.strip())
    msg["sdp"] = parse_sdp(body) if msg["has_sdp"] else None
    msg["raw"] = text[:RAW_LIMIT]
    return msg


# --------------------------------------------------------------------------
# Programme principal
# --------------------------------------------------------------------------

def decode(path):
    linktypes, packets = read_capture(path)
    reasm = Ipv4Reassembler()
    messages, total = [], 0
    for frame, ts, lt, pkt in packets:
        total += 1
        etype, ip = l2_to_l3(lt, pkt)
        if etype is None:
            continue
        l4 = l3_to_l4(etype, ip, reasm)
        if not l4:
            continue
        src, dst, proto, seg = l4
        if proto == 17 and len(seg) >= 8:
            sport, dport = struct.unpack(">HH", seg[:4])
            chunks, transport = [seg[8:]] if looks_like_sip(seg[8:]) else [], "UDP"
        elif proto == 6 and len(seg) >= 20:
            sport, dport = struct.unpack(">HH", seg[:4])
            doff = (seg[12] >> 4) * 4
            chunks, transport = split_sip_stream(seg[doff:]), "TCP"
        else:
            continue
        for raw in chunks:
            try:
                m = parse_sip(raw)
            except Exception:  # message tronqué ou corrompu : on l'ignore
                continue
            m.update({
                "frame": frame, "ts": ts, "src": src, "sport": sport,
                "dst": dst, "dport": dport, "transport": transport,
                "size": len(raw),
            })
            messages.append(m)
    return {
        "linktypes": [lt if isinstance(lt, int) else lt[0] for lt in linktypes],
        "packets_total": total,
        "sip_count": len(messages),
        "messages": messages,
    }


def main():
    if len(sys.argv) < 2:
        print("Usage : python sip_decode.py <capture.pcap> [sortie.json]", file=sys.stderr)
        sys.exit(2)
    try:
        result = decode(sys.argv[1])
    except Exception as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(1)
    out = json.dumps(result, ensure_ascii=False)
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)


if __name__ == "__main__":
    main()
