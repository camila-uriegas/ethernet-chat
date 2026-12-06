from scapy.all import sendp, Ether, Raw, get_if_hwaddr

IFACE = "enp0s1"
ETHERTYPE = 0x88B5

frame = Ether(src=get_if_hwaddr(IFACE), dst="ff:ff:ff:ff:ff:ff", type=ETHERTYPE) / Raw(b"hello from VM1")
sendp(frame, iface=IFACE)
print("Frame sent")
