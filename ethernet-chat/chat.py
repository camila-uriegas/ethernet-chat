import struct, sys, threading, time
from scapy.all import sendp, sniff, Ether, Raw, get_if_hwaddr

IFACE = "enp0s1"
ETHERTYPE = 0x88B5
BROADCAST = "ff:ff:ff:ff:ff:ff"

# Header: version(1) type(1) seq(2) username(16) length(2) = 22 bytes
HDR_FMT = "!BBH16sH"
HDR_LEN = struct.calcsize(HDR_FMT)
VERSION = 1
MSG_CHAT, MSG_JOIN, MSG_LEAVE, MSG_HELLO = 0, 1, 2, 3

username = sys.argv[1] if len(sys.argv) > 1 else "anon"
dest = sys.argv[2].lower() if len(sys.argv) > 2 else BROADCAST
MY_MAC = get_if_hwaddr(IFACE).lower()
seq = 0
users = {}
logfile = open(f"chat_{username}.log", "a")

def log(line):
    logfile.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}\n")
    logfile.flush()

def show(line):
    print(f"\r{line}\n> ", end="", flush=True)
    log(line)

def send(msg_type, text="", to=BROADCAST):
    global seq
    body = text.encode()[:1400]
    hdr = struct.pack(HDR_FMT, VERSION, msg_type, seq,
                      username.encode()[:16], len(body))
    seq = (seq + 1) & 0xFFFF
    frame = Ether(src=MY_MAC, dst=to, type=ETHERTYPE) / Raw(hdr + body)
    sendp(frame, iface=IFACE, verbose=False)

def handle(pkt):
    eth = pkt[Ether]
    if eth.src.lower() == MY_MAC:                       # ignore our own frames
        return
    if eth.dst.lower() not in (MY_MAC, BROADCAST):      # ignore frames for others
        return
    data = bytes(pkt[Raw].load)
    if len(data) < HDR_LEN:
        return
    ver, mtype, s, uname, length = struct.unpack(HDR_FMT, data[:HDR_LEN])
    if ver != VERSION:
        return
    text = data[HDR_LEN:HDR_LEN + length].decode(errors="replace")
    name = uname.rstrip(b"\x00").decode(errors="replace")
    if mtype == MSG_CHAT:
        private = eth.dst.lower() == MY_MAC
        show(f"[{name} -> you] {text}" if private else f"[{name}] {text}")
    elif mtype == MSG_JOIN:
        users[name] = eth.src
        show(f"*** {name} joined ({eth.src})")
        send(MSG_HELLO, to=eth.src)                     # tell the newcomer we're here
    elif mtype == MSG_HELLO:
        users[name] = eth.src
    elif mtype == MSG_LEAVE:
        users.pop(name, None)
        show(f"*** {name} left")

def listen():
    sniff(iface=IFACE, prn=handle, store=False,
          lfilter=lambda p: p.haslayer(Ether) and p.type == ETHERTYPE and p.haslayer(Raw))

threading.Thread(target=listen, daemon=True).start()
time.sleep(0.5)
print(f"Chatting as {username} on {IFACE} (MAC {MY_MAC}) -> {dest}")
print("Commands: /users  /quit")
send(MSG_JOIN)

while True:
    try:
        text = input("> ")
    except (EOFError, KeyboardInterrupt):
        break
    cmd = text.strip()
    if cmd == "/quit":
        break
    if cmd == "/users":
        print("Online:", ", ".join(f"{n} ({m})" for n, m in users.items()) or "nobody yet")
        continue
    if cmd:
        send(MSG_CHAT, cmd, to=dest)
        log(f"[me -> {dest}] {cmd}")

send(MSG_LEAVE)
