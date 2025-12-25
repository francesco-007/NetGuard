# NetGuard: Lightweight Network Intrusion Detection System (IDS)

**NetGuard** is a low-level network traffic analyzer and security monitoring tool written in pure **C** for Linux. It interfaces directly with the Linux Kernel using raw sockets (`AF_PACKET`) to capture, parse, and analyze TCP/IP traffic in real-time.

It features a custom stateful inspection engine to detect **Port Scanning** attacks and provides deep-packet inspection (DPI) capabilities for HTTP traffic.

## 🚀 Key Features

* **Raw Socket Sniffing:** Bypasses the OS network stack to capture raw Ethernet frames.
* **Protocol Parsing:** Manually implements parsing logic for Ethernet (L2), IP (L3), and TCP (L4) headers without external libraries.
* **Stateful Intrusion Detection:** Tracks connection states in memory to detect anomalies like **SYN Scan attacks**.
* **Payload Extraction:** Decodes and displays ASCII payloads from unencrypted TCP streams (e.g., HTTP GET requests).
* **Modular Architecture:** Separation of concerns between Packet Driver, Protocol Analyzer, and Logging Engine.

## 📂 Project Structure

```text
NetGuard/
├── src/
│   ├── main.c        # Driver: Socket creation & event loop
│   ├── analyzer.c    # Security: Stateful port scan detection
│   ├── logger.c      # Visualization: Payload decoding & printing
│   ├── analyzer.h    # Header definitions
│   └── logger.h      # Header definitions
├── Makefile          # Build automation
└── README.md         # Documentation
```

## 🛠️ Technical Implementation

* **Language:** C (C11 Standard)
* **Networking:** Linux Raw Sockets (`<sys/socket.h>`, `<linux/if_packet.h>`)
* **Memory Management:** Manual buffer handling and pointer arithmetic for zero-copy header parsing.
* **Concurrency:** Event-driven single-threaded loop optimized for low latency.

## ⚙️ Build & Run

**Prerequisites:** Linux OS (Ubuntu/Debian recommended) with GCC.

1.  **Compile the project:**
    ```bash
    make
    ```

2.  **Run with privileges (Required for Promiscuous Mode):**
    ```bash
    sudo ./netguard
    ```

## 🧪 Usage Examples

### 1. HTTP Traffic Analysis
NetGuard automatically logs unencrypted traffic. Open a browser and visit `http://example.com`.
```text
[TCP Log] 192.168.1.5:4522 -> 93.184.216.34:80
Payload: GET / HTTP/1.1..Host: example.com...
```

### 2. Attack Detection (Port Scan)
Simulate a port scan using `nmap` or `curl` to trigger the stateful detection engine:

```bash
# Example attack simulation
nmap -p 80,81,82,83,84 localhost

[ALERT] PORT SCAN DETECTED! IP: 127.0.0.1 has scanned 5 ports!
[ALERT] PORT SCAN DETECTED! IP: 127.0.0.1 has scanned 6 ports!
[ALERT] PORT SCAN DETECTED! IP: 127.0.0.1 has scanned 7 ports!
```

## 🛠️ Skills Demonstrated
* **C System Programming:** Manual memory management, pointer arithmetic, and struct casting.
* **Network Protocols:** Deep understanding of Ethernet, IP, TCP, and HTTP packet structures.
* **Linux Kernel API:** Direct interaction with Raw Sockets (`AF_PACKET`) and promiscuous mode.
* **Security Engineering:** Implementing stateful analysis algorithms for anomaly detection.
