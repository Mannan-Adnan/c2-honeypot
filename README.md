# C2 Honeypot Kit

A deception layer that **looks like your C2**, sits on a separate public VPS, and logs
every scanner and every attacker who finds it. Two sensors feed one Wazuh manager:

| Sensor | What it mimics | Port | Log |
|--------|----------------|------|-----|
| **Cowrie** | The C2's SSH access | 22 (→2222) | `cowrie.json` |
| **Flask trap** | The C2's `/devices` admin panel + `/push` command endpoint | 8080 | `honeypot.log` (JSON lines) |

Both logs are shipped to **Wazuh** by the agent and matched by custom rules that fire on:
SSH brute force, use of the decoy credentials (a successful login to the fake shell), and any
`POST /push` from a non-whitelisted IP (an attempt to drive the fake C2).

> **Results of the live run are written up in [`REPORT.md`](REPORT.md)** (with a
> print-ready PDF in [`writeup/`](writeup/)). Short version: **152 distinct source IPs** over a
> ~49h window (107 probing SSH, 47 the web panel) — real research scanners (Palo Alto, Censys-class,
> zgrab, Infrawatch) found and fingerprinted the decoy within hours; the full detection pipeline is
> proven firing on both live and controlled traffic.

```
                       public internet (scanners + attackers)
                                     │
             ┌───────────────────────┼────────────────────────┐
             │                       │                         │
        :22 SSH                 :8080 HTTP                      │
             │                       │                         │
   ┌─────────▼─────────┐   ┌─────────▼──────────┐              │
   │  Cowrie honeypot  │   │  Flask C2 decoy    │   HONEYPOT VPS (public IP)
   │  (fake shell)     │   │  /devices  /push   │              │
   └─────────┬─────────┘   └─────────┬──────────┘              │
             │ cowrie.json           │ honeypot.log            │
             └───────────┬───────────┘                         │
                         │ Wazuh agent (log collector)         │
                         └──────────────────┬──────────────────┘
                                            │ 1514/tcp (encrypted)
                                 ┌──────────▼───────────┐
                                 │    Wazuh manager     │  (your existing box)
                                 │  decoders + rules    │
                                 └──────────────────────┘
```

> **The real C2 is never exposed here.** This VPS runs *only* the decoys. Keep it on a
> separate IP / provider from the production C2 so a compromise of the honeypot teaches
> the attacker nothing about the real asset.

## Repository layout

```
HoneyPot/
├── README.md                     ← you are here
├── cowrie/
│   ├── userdb.txt                fake credentials that "work"
│   ├── cowrie.cfg                Cowrie config overrides (C2-looking banner)
│   ├── cowrie.service            systemd unit
│   └── setup-cowrie.sh           one-shot installer (Ubuntu 22.04/24.04)
├── flask-trap/
│   ├── app.py                    fake /devices panel + /push trap
│   ├── requirements.txt
│   ├── templates/
│   │   ├── login.html
│   │   └── devices.html
│   ├── flask-honeypot.service    systemd unit
│   └── setup-flask.sh            one-shot installer
├── wazuh/
│   ├── local_decoder.xml         optional src_ip→srcip enrichment (GeoIP)
│   ├── local_rules.xml           the 12 detection rules
│   └── agent-localfiles.md       ossec.conf <localfile> blocks for the agent
├── analysis/
│   ├── parse_hits.py             build the attacker IP/UA/payload table
│   └── attackers.csv             captured per-IP data from the live run
├── REPORT.md                     the write-up (results of the 48h run)
└── writeup/
    ├── Honeypot-C2-Report.pdf    print-ready version of the report
    └── evidence/                 screenshots referenced in the report
```

## Deploy order (≈30 min)

1. **Spin up a fresh VPS** on a public IP, separate from the C2. Ubuntu 22.04/24.04.
   Move real SSH admin to a high port first (see `cowrie/setup-cowrie.sh` header).
2. **Cowrie** — `sudo bash cowrie/setup-cowrie.sh`
3. **Flask trap** — `sudo bash flask-trap/setup-flask.sh`
4. **Wazuh agent** — install the agent, register it to your manager, then paste the
   blocks from `wazuh/agent-localfiles.md` into `/var/ossec/etc/ossec.conf` and restart.
5. **Wazuh manager** — copy `wazuh/local_rules.xml` and `wazuh/local_decoder.xml` into
   `/var/ossec/etc/rules/` and `/var/ossec/etc/decoders/`, then
   `sudo /var/ossec/bin/wazuh-control restart`. Validate each rule with
   `wazuh-logtest` (sample events are in `wazuh/agent-localfiles.md`).
6. **Open the firewall** for 22 and 8080 inbound; let it run **48 hours**.
7. **Harvest** — `python3 analysis/parse_hits.py` to build the attacker table, then write
   up the results (see [`REPORT.md`](REPORT.md) for this run's write-up).

## Done-when checklist

- [x] Cowrie logged inbound SSH probes (107 distinct IPs; mostly banner-grabbers, a few auth attempts)
- [x] Flask logged HTTP scans (`flask.scan`) from real research scanners (47 distinct IPs)
- [x] Wazuh rule **100201** (HTTP scan) fired on live traffic
- [x] Wazuh rules **100102 / 100103 / 100104 / 100205** validated firing (`wazuh-logtest` + controlled test)
- [ ] *(open)* Rule **100205** on a **wild** `POST /push` — no protocol-aware actor found the decoy in the window (see [`REPORT.md`](REPORT.md) §4)

## Safety notes

- A honeypot is an **attractor**. Run it on a disposable VPS with nothing else on it.
- Cowrie is a *medium*-interaction honeypot — the "shell" is emulated, downloads are
  captured but never executed. Still, treat the box as hostile: no shared creds, no
  access to the C2, snapshot before you start, destroy after.
- Everything you collect (IPs, payloads, downloaded samples) is **threat intel** — handle
  captured malware in an isolated environment only.
