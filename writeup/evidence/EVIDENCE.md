# Evidence — Honeypot-in-front-of-C2 project

Screenshots captured during build & validation on AWS EC2 (`54.153.157.45`,
Ubuntu, admin SSH on :64222, Cowrie honeypot on :22→2222).

Numbering is chronological. The **bold** ones are the key proof shots for the writeup.

| File | What it shows |
|------|---------------|
| screenshot-01.png | AWS — Explore AWS / credits (free hosting path) |
| screenshot-02.png | AWS EC2 — $100 credits / dashboard |
| screenshot-03.png | AWS — AMI selection (Ubuntu) |
| screenshot-04.png | AWS — default service access / IAM prompt |
| screenshot-05.png | AWS — network settings |
| screenshot-06.png | AWS — security group rule(s) |
| screenshot-07.png | AWS — all security group rules (22 / 8080 / 64222) |
| screenshot-08.png | AWS — configure storage (8 GiB) |
| screenshot-09.png | AWS — launch success (instance id) |
| screenshot-10.png | AWS — instance running, public IP |
| screenshot-11.png | AWS — instance details |
| screenshot-12.png | First SSH into the box (ubuntu@ip-172-31-35-174) |
| screenshot-13.png | sshd moved to :64222 (admin port) |
| screenshot-14.png | scp — uploading the kit |
| screenshot-15.png | Cowrie install output |
| screenshot-16.png | cowrie.service troubleshooting |
| screenshot-17.png | Cowrie running / listening on :2222 |
| screenshot-18.png | Cowrie diagnostics |
| screenshot-19.png | Cowrie diagnostics / logs |
| screenshot-20.png | Cowrie config / userdb |
| screenshot-21.png | Downloads folder — locating the AWS .pem key |
| **screenshot-22.png** | **flask-trap/setup-flask.sh — the Flask C2 decoy installer** |
| **screenshot-23.png** | **PROOF: decoy login `root/toor` succeeds → fake `c2-prod-01` shell; `whoami`, `uname -a`, `cat /etc/passwd` captured** |
| **screenshot-24.png** | **PROOF: Flask C2 decoy login page ("Device Control Console", node c2-prod-01) live on :8080** |
| **screenshot-25.png** | **PROOF: fake device fleet after decoy admin login; note the bait `POST /push` dispatch docs with fake Bearer token** |
| **screenshot-26.png** | **PROOF: PowerShell `curl POST /push` — fake C2 replies "command dispatched to online devices, targets:4" (the bait convinces the attacker)** |
| **screenshot-27.png** | **PROOF (MONEY SHOT): flask.push event in honeypot.log — src_ip, curl User-Agent, and full captured body `{"target":"all","cmd":"id;uname -a"}`; also flask.login.success + flask.scan** |
| **screenshot-28.png** | **PROOF: Wazuh Manager 4.14.11 installed and `active (running)` on the honeypot box** |
| **screenshot-29.png** | **PROOF: wazuh-logtest validates rules 100101/100102 (brute force trips on 5th fail) and 100201 (scan) + 100205 (push)** |
| **screenshot-30.png** | **PROOF (CAPSTONE): live alerts in /var/ossec/logs/alerts/alerts.json — real 100205 /push, 100103 decoy login, 100104 command, all src 154.192.15.34** |

> NOTE: captions 01–20 are my best reconstruction from the build order — open each
> and adjust the text if any is off. 21–23 are verified.

## The money shots for the report
- **screenshot-23.png** — a full attacker session inside the honeypot: successful
  decoy credential login, fake filesystem served, commands captured. This is the
  Cowrie "done-when" evidence (SSH attempt logged + rule 100103/100104 trigger path).
- Real-world capture (from the logs, not a screenshot): scanner IPs
  `139.19.117.131` (DE), `95.114.114.217`, `27.112.70.187` hit the fake C2 on :2222
  unprompted during the build window.
