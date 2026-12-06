from scapy.all import sniff, Ether, Raw, get_if_hwaddr

IFACE = "enp0s1"
ETHERTYPE = 0x88B5
MY_MAC = get_if_hwaddr(IFACE)

def handle(pkt):
    if pkt[Ether].src == MY_MAC:         #ignore our own frames
        return

    print(f"From {pkt[Ether].src}: {pkt[Raw].load.decode(errors='replace')}")

print(f"Listening on {IFACE} for EtherType {hex(ETHERTYPE)}...")
sniff(iface=IFACE, prn=handle, store=False,
    lfilter=lambda p: p.haslayer(Ether) and p.type == ETHERTYPE and p.haslayer(Raw))
