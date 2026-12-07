# Ethernet Chat

A small chat application that runs directly on raw Ethernet frames (Layer 2 only, no IP addresses), written in Python with Scapy.

## How it works

Messages are sent as custom Ethernet II frames with EtherType `0x88B5`. The receiver filters on that EtherType, so it ignores all other traffic. Each frame's payload starts with a 22-byte header, followed by the message text.

| Field | Size | Purpose |
|---|---|---|
| Version | 1 B | Protocol version (1) |
| Msg type | 1 B | 0 = chat, 1 = join, 2 = leave, 3 = hello (presence reply) |
| Seq number | 2 B | Increments with each frame sent |
| Username | 16 B | Sender name, padded with zeros |
| Length | 2 B | Length of the message text (used to strip Ethernet padding) |

The header is packed with Python's `struct` module using the format `!BBH16sH`.

## Features

- Two-way chat over raw Ethernet frames
- Broadcast mode (`ff:ff:ff:ff:ff:ff`) and unicast mode (destination MAC given as an argument)
- Join/leave notifications and a `/users` command
- Frames addressed to other MACs are ignored
- Timestamped message log per user (`chat_<username>.log`)

## Test environment

- Host: MacBook (Apple M2), UTM
- Two Ubuntu Server VMs (ARM64), each with 2 GB RAM
- Network mode: Shared Network (both VMs on the same virtual Layer 2 segment)
- Interface: `enp0s1`

| VM | MAC address |
|---|---|
| vm1 | `9e:27:79:b2:33:47` |
| vm2 | `96:9b:ae:89:55:cc` |

## Setup

On each VM:

```bash
sudo apt update
sudo apt install -y python3-scapy tcpdump
```

## Usage

Raw sockets need root, so use `sudo`.

**Broadcast chat:**

```bash
# VM1
sudo python3 chat.py alice
# VM2
sudo python3 chat.py bob
```

**Unicast chat** (give the other VM's MAC as the second argument):

```bash
# VM1
sudo python3 chat.py alice 96:9b:ae:89:55:cc
# VM2
sudo python3 chat.py bob 9e:27:79:b2:33:47
```

**Commands:** `/users` lists who is online, `/quit` exits.

## Files

- `chat.py`: the full chat application
- `sender.py` / `receiver.py`: the first single-frame test scripts
- `*.pcap`: sample Wireshark captures (broadcast and unicast)
- `chat_*.log`: sample chat logs

## Capturing traffic

```bash
sudo tcpdump -i enp0s1 -w capture.pcap ether proto 0x88b5
```

Open the file in Wireshark and filter with `eth.type == 0x88b5`.

## References

- Scapy documentation: https://scapy.readthedocs.io
- freeCodeCamp, "How to Use Scapy - Python Networking Tool Explained"
- IEEE EtherType registry
