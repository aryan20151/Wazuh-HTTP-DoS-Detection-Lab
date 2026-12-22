\# Wazuh SIEM — HTTP DoS Detection Lab (MITRE T1499)



A hands-on SOC detection engineering lab demonstrating end-to-end log ingestion, custom PCRE2 decoding, correlation rule authoring, and alert triage for a simulated HTTP Denial-of-Service (DoS) burst attack using \*\*Wazuh v4.9.2\*\*, \*\*Docker\*\*, \*\*WSL2 (Ubuntu)\*\*, and a \*\*Windows 11 endpoint agent\*\*.



\---



\## Repository Structure



```text

Wazuh-HTTP-DoS-Detection-Lab/

├── README.md

├── configs/

│   ├── local\_decoder.xml

│   └── local\_rules.xml

└── screenshots/

&#x20;   ├── 01-wazuh-dos-alerts.png

&#x20;   └── 02-wazuh-dos-alert-details.png

```



\---



\## Lab Objectives



\- Simulate a high-rate HTTP request burst (`100` concurrent requests) against a local web server.

\- Ingest custom HTTP access logs from a shared path (`D:\\DoSLab\\access.log`) via the Wazuh Windows Agent (`Windows-PC`).

\- Author a custom \*\*PCRE2 decoder\*\* (`python-http`) to parse Python `http.server` log entries and extract `srcip`, `action`, and `url`.

\- Create correlated \*\*Wazuh detection rules\*\* (`100100` \& `100101`) to trigger a \*\*Level 10 (High Severity)\*\* alert when 20+ requests originate from the same IP within 10 seconds, mapped to \*\*MITRE ATT\&CK T1499\*\* (Endpoint Denial of Service).

\- Validate rules with `wazuh-logtest` and triage triggered alerts inside the Wazuh Dashboard.



\---



\## Environment \& Architecture



| Component | Details |

| :--- | :--- |

| \*\*Host OS\*\* | Windows 11 Home Single Language |

| \*\*SIEM Server\*\* | Wazuh v4.9.2 (Single-node Docker stack on WSL2 `Ubuntu-24.04`) |

| \*\*Endpoint Agent\*\* | Wazuh Windows Agent (`Windows-PC`, Agent ID: `001`) |

| \*\*Target Server\*\* | Python 3 `http.server` on port `8080` (logging to `/mnt/d/DoSLab/access.log`) |

| \*\*Attack Simulation\*\* | Concurrent `curl` loop (100 HTTP GET requests) from WSL2 |

| \*\*Detection Mapping\*\* | Custom Rules `100100` (Level 3) \& `100101` (Level 10 — MITRE `T1499`) |



\---



\## Step-by-Step Implementation



\### 1. Start the Target HTTP Server \& Generate Access Logs



To avoid Windows Hyper-V/Firewall routing timeouts between WSL2 and the Windows host, the Python HTTP server was hosted inside WSL2 while writing logs directly to the shared Windows path monitored by the Wazuh agent:



```bash

mkdir -p /mnt/d/DoSLab

python3 -m http.server 8080 > /mnt/d/DoSLab/access.log 2>\&1 \&

```



\### 2. Custom Decoder (`configs/local\_decoder.xml`)



Because Python `http.server` timestamps differ slightly from the default Apache format, Wazuh's built-in `web-accesslog` decoder did not match initially. A custom PCRE2 decoder was created in `/var/ossec/etc/decoders/local\_decoder.xml`:



```xml

<decoder name="python-http">

&#x20; <prematch type="pcre2">^\\d+\\.\\d+\\.\\d+\\.\\d+ - - \\\[</prematch>

</decoder>



<decoder name="python-http-child">

&#x20; <parent>python-http</parent>

&#x20; <regex type="pcre2">^(\\d+\\.\\d+\\.\\d+\\.\\d+) - - \\\[.+\\] "(\\w+) (\\S+) HTTP</regex>

&#x20; <order>srcip, action, url</order>

</decoder>

```



\### 3. Custom Detection Rules (`configs/local\_rules.xml`)



Added to `/var/ossec/etc/rules/local\_rules.xml`:



```xml

<group name="local,web,dos,">

&#x20; <rule id="100100" level="3">

&#x20;   <decoded\_as>python-http</decoded\_as>

&#x20;   <match>GET / HTTP/1.1</match>

&#x20;   <description>HTTP GET request logged on local DoS lab server</description>

&#x20; </rule>



&#x20; <rule id="100101" level="10" frequency="20" timeframe="10">

&#x20;   <if\_matched\_sid>100100</if\_matched\_sid>

&#x20;   <same\_source\_ip />

&#x20;   <description>Possible HTTP DoS Attack: High request rate detected (20+ requests in 10s)</description>

&#x20;   <mitre>

&#x20;     <id>T1499</id>

&#x20;   </mitre>

&#x20; </rule>

</group>

```



\### 4. Rule Validation with `wazuh-logtest`



Before restarting the manager, the decoder and rule were validated against a real log sample:



```bash

echo '127.0.0.1 - - \[22/Dec/2026 11:41:44] "GET / HTTP/1.1" 200 -' | \\

&#x20; docker exec -i single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest

```



Result:

\- \*\*Phase 2:\*\* Matched `python-http` (`srcip: 127.0.0.1`, `action: GET`, `url: /`)

\- \*\*Phase 3:\*\* Triggered Rule `100100` (Level `3`) — `\*\*Alert to be generated.`



Restart the Wazuh Manager to apply the configuration:



```bash

docker restart single-node-wazuh.manager-1

```



\### 5. Simulate the HTTP DoS Burst



```bash

for i in {1..100}; do

&#x20; curl -s --max-time 2 -o /dev/null \[http://127.0.0.1:8080/](http://127.0.0.1:8080/) \&

done; wait

echo "Burst complete!"

```



Verify logs generated in `access.log`:



```bash

tail -n 10 /mnt/d/DoSLab/access.log

```



\---



\## Verification \& Alert Triage



In the Wazuh Dashboard (`https://localhost`) under \*\*Threat Hunting → Events\*\*, filtering with:



```text

rule.id: 100101

```



returned \*\*5 high-severity (Level 10) alerts\*\* on agent `Windows-PC` (`001`) within \~1.2 seconds (`17:24:54.352` to `17:24:55.593`), confirming the correlation rule fired accurately on the 100-request burst.



\### Screenshots



\#### 1. DoS Alerts Summary (`rule.id: 100101`, Level 10 — 5 hits)

!\[Wazuh DoS Alerts](screenshots/01-wazuh-dos-alerts.png)



\#### 2. Expanded Alert Details (`data.srcip` \& MITRE `T1499`)

!\[Wazuh DoS Alert Details](screenshots/02-wazuh-dos-alert-details.png)



\---



\## Cleanup



Stop the background Python HTTP server after testing:



```bash

pkill -f "http.server 8080"

```



\---



\## Disclaimer



All testing in this repository was conducted strictly within an isolated local home lab environment for educational and defensive security purposes.



