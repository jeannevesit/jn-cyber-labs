# Traffic Lab — Isolated Packet Capture Environment

A lightweight, isolated Docker lab designed to generate safe, repeatable plaintext HTTP and DNS traffic on a private bridge network (`jn_lab_net`) without stressing host memory.

## Start the Lab

Make sure Docker Desktop is running, then run:

```bash
cd labs/traffic-lab
docker compose up -d
```

## Capture a Safe Lab PCAP (Traditional Tool Comparison)

Capture 30 packets directly from the client container using `tcpdump` and copy the file to your host:

```bash
docker exec jn-lab-client tcpdump -i eth0 -c 30 -w /tmp/lab-sample.pcap
docker cp jn-lab-client:/tmp/lab-sample.pcap ./lab-sample.pcap
```

Then inspect it with **JN Shark**:

```bash
jn-shark read labs/traffic-lab/lab-sample.pcap
```

## Stop & Clean Up

```bash
cd labs/traffic-lab
docker compose down
```
