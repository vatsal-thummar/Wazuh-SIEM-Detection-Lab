# Multi-Host Wazuh SIEM & Threat Detection Lab

A controlled multi-host security monitoring lab built with Wazuh, Windows Sysmon, Ubuntu endpoint telemetry, and Kali Linux attack simulations. The project demonstrates centralized endpoint log collection, custom detection rules, and multi-stage event correlation.

---

## 1. Project Overview

The objective of this lab was to build a centralized SIEM environment capable of:
- Collecting security telemetry from Windows and Linux endpoints.
- Monitoring Windows process creation through Sysmon.
- Monitoring Linux authentication, firewall, and file-integrity events.
- Detecting controlled attack simulations across network, authentication, execution, persistence, and file-integrity vectors.
- Extending built-in Wazuh detection with custom rules (`local_rules.xml`).
- Correlating multi-stage events into higher-severity alerts.

*Note: This is a controlled detection-engineering lab, not a production SOC deployment.*

---

## 2. Lab Architecture & Telemetry Verification

```text
                     KALI-ATTACKER
                     192.168.36.129
                     Nmap / Hydra / Evil-WinRM
                           |
               Controlled test activity
                           |
             +-------------+-------------+
             |                           |
             v                           v
      UBUNTU-TARGET                 WIN11-HOST
      192.168.36.131                192.168.36.1
      Wazuh Agent                   Wazuh Agent
      UFW / auth logs               Sysmon
      File Integrity                Windows Security Log
             |                           |
             +-------------+-------------+
                           |
                           v
                     WAZUH-SIEM
                     192.168.36.130
                     Wazuh Manager / Rules / Alerts / Dashboard
```

### Host Inventory

| Host | IP Address | Role | Telemetry Collected |
|---|---|---|---|
| **WAZUH-SIEM** | `192.168.36.130` | SIEM Manager (VM) | Wazuh manager, rules engine, and alert dashboard |
| **KALI-ATTACKER** | `192.168.36.129` | Activity Generator (VM) | Nmap, Hydra, Evil-WinRM |
| **UBUNTU-TARGET** | `192.168.36.131` | Linux Endpoint (VM) | Authentication logs (`auth.log`), UFW firewall logs, File Integrity Monitoring (FIM) |
| **WIN11-HOST** | `192.168.36.1` | Windows Endpoint (Physical Host) | Sysmon (`sysmon_event1`) and Windows Security Event Logs |

### Software & Tool Versions

| Component | Version / Detail | Purpose |
|---|---|---|
| **Wazuh** | `4.14.7` | SIEM manager, endpoint agents, custom rules, and dashboard |
| **Sysmon** | `15.21` | Windows process-creation and system telemetry |
| **Ubuntu** | `22.04.5 LTS` | Linux monitored endpoint |
| **Nmap** | `7.95` | Network reconnaissance simulation |
| **Hydra** | `9.6` | Authentication-failure simulation |
| **Evil-WinRM** | `3.7` | Remote Windows management test access |
| **VMware Workstation 17 Pro** | `17.6.4` | Virtual lab hypervisor |
| **UFW** | Built-in | Ubuntu host firewall |

### Baseline Agent & Telemetry Verification

- **Wazuh Manager Agent Status:** Verified active connections for both `UBUNTU-TARGET` and `WIN11-HOST`.
  ![Wazuh Agent Status](evidence/Agent_Status.png)
- **Windows Agent Status:** Verified active Windows 11 agent service and telemetry pipeline.
  ![Windows Agent Status](evidence/Win_%20Agent_%20Status.png)
- **Ubuntu Endpoint Authentication & Sudo Telemetry:** Verified baseline authentication log ingestion and built-in privilege alert detection (`Rule 5402`).
  ![Ubuntu Auth Test](evidence/Ubuntu_edpoint_Auth_Test.png)
  ![Wazuh Rule 5402 Detection](evidence/Wazuh%20Event%20Detection%20(Rule%205402).png)

---

## 3. Custom Detection Engineering

Custom detection rules were authored in `/var/ossec/etc/rules/local_rules.xml`:
- **`100100`** — UFW blocked network connection (Level 8)
- **`100102`** — Suspicious encoded PowerShell execution via WinRM (Level 10)
- **`100103`** — Suspicious CertUtil encoding activity via WinRM (Level 10)
- **`100104`** — Multi-stage correlation: failed Windows logon followed by encoded PowerShell via WinRM (Level 12)
- **`100105`** — Multi-stage correlation: failed logon, encoded PowerShell, and scheduled task creation (Level 14)

### Rule `100100` — UFW Blocked Network Connection (Level 8)

```xml
<rule id="100100" level="8">
    <if_sid>4100</if_sid>
    <match>UFW BLOCK</match>
    <description>UFW blocked network connection detected</description>
    <group>firewall,network_scan,</group>
</rule>
```
- **Logic:** Triggers when parent firewall rule `4100` matches the string `UFW BLOCK` during port scan activity.

### Rule `100102` — Encoded PowerShell via WinRM (Level 10)

```xml
<rule id="100102" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.originalFileName" type="pcre2">(?i)PowerShell\.EXE</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)-EncodedCommand</field>
    <field name="win.eventdata.parentImage" type="pcre2">(?i)wsmprovhost\.exe</field>
    <description>Suspicious encoded PowerShell execution via WinRM detected</description>
    <mitre>
        <id>T1059.001</id>
        <id>T1021.006</id>
    </mitre>
    <group>powershell,winrm,execution,</group>
</rule>
```
- **Logic:** Evaluates Sysmon Event ID 1 (`sysmon_event1`) for `PowerShell.EXE` spawned by the WinRM host process (`wsmprovhost.exe`) with `-EncodedCommand` in the command line.
- **MITRE ATT&CK:** `T1059.001` (PowerShell), `T1021.006` (Windows Remote Management).

### Rule `100103` — CertUtil Encoding via WinRM (Level 10)

```xml
<rule id="100103" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.originalFileName" type="pcre2">(?i)CertUtil\.exe</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)-encode</field>
    <field name="win.eventdata.parentImage" type="pcre2">(?i)wsmprovhost\.exe</field>
    <description>Suspicious CertUtil encoding activity via WinRM detected</description>
    <mitre><id>T1105</id></mitre>
    <group>lolbin,certutil,winrm,execution,</group>
</rule>
```
- **Logic:** Evaluates Sysmon Event ID 1 for `CertUtil.exe` invoked with `-encode` under `wsmprovhost.exe`.
- **MITRE ATT&CK:** `T1105` (configured in rule XML; note that the lab test specifically validated local file encoding via `-encode` rather than external file download).

### Rule `100104` — Failed Logon Followed by Encoded PowerShell (Level 12)

```xml
<rule id="100104" level="12">
    <if_sid>100102</if_sid>
    <if_matched_sid>60122</if_matched_sid>
    <description>Multi-stage attack: failed Windows logon followed by encoded PowerShell via WinRM</description>
    <group>correlation,multi_stage_attack,winrm,</group>
</rule>
```
- **Logic:** Correlates a current match on custom Rule `100102` with a prior match on built-in Windows failed-logon Rule `60122`.

### Rule `100105` — Multi-Stage Attack Correlation (Level 14)

```xml
<rule id="100105" level="14">
    <if_sid>60228</if_sid>
    <if_matched_sid>100104</if_matched_sid>
    <description>Multi-stage attack detected: failed logon, encoded PowerShell, and scheduled task creation</description>
    <mitre>
        <id>T1053.005</id>
        <id>T1059.001</id>
        <id>T1021.006</id>
    </mitre>
    <group>correlation,multi_stage_attack,persistence,execution,</group>
</rule>
```
- **Logic:** Escalates severity to Level 14 when scheduled-task creation (`Rule 60228`) occurs after Rule `100104` has already fired.
- **MITRE ATT&CK:** `T1053.005` (Scheduled Task), `T1059.001` (PowerShell), `T1021.006` (Windows Remote Management).

---

## 4. Adversary Simulation Scenarios & Evidence

### Summary Matrix

| Scenario | Activity / Tool | Target | Triggered Rule IDs | Severity |
|---|---|---|---|---|
| **S1** | Nmap TCP SYN port scan | `UBUNTU-TARGET` | `100100` (Custom) | Level 8 |
| **S2** | Hydra SSH failed-login simulation | `UBUNTU-TARGET` | `5760`, `2502` | Levels 5, 10 |
| **S3** | Hydra SMB2 failed-login simulation | `WIN11-HOST` | `60122`, `60105` | Level 5 |
| **S4** | Encoded PowerShell via Evil-WinRM | `WIN11-HOST` | `100102` (Custom) | Level 10 |
| **S5** | CertUtil `-encode` via Evil-WinRM | `WIN11-HOST` | `100103` (Custom) | Level 10 |
| **S6** | Scheduled-task creation via WinRM | `WIN11-HOST` | `60228` (Windows Event `4698`) | Level 4 |
| **S7** | Modification of monitored Linux file | `UBUNTU-TARGET` | `550`, `5402` | Levels 7, 3 |
| **S8** | Privilege-related command (`sudo find`) | `UBUNTU-TARGET` | `5402` | Level 3 |
| **S9** | Suspicious file creation in `/tmp` | `UBUNTU-TARGET` | `554`, `5402` | Levels 5, 3 |
| **S10** | Failed logon → Encoded PowerShell → Scheduled task | `WIN11-HOST` | `60122`, `100104`, `60228`, `100105` | Levels 5, 12, 4, 14 |

---

### Scenario 1: Network Reconnaissance (Nmap TCP SYN Scan)
- **Command Executed:**
  ```bash
  nmap -Pn -sS -p 21,22,23,25,53,80,110,443,445,8080,8888,995 192.168.36.131
  ```
- **Detection:** UFW logged blocked packets on `UBUNTU-TARGET`, triggering custom Rule `100100` (Level 8).
- **Evidence:**
  - ![Wazuh Agent Status](evidence/Scenario-1/S1_06_Wazuh_Agent_Status.png)
  - ![Kali Nmap Port Scan](evidence/Scenario-1/S1_01_Kali_Nmap_Port_Scan.png)
  - ![Ubuntu UFW Blocked Traffic](evidence/Scenario-1/S1_02_Ubuntu_UFW_Blocked_Traffic.png)
  - ![Custom Rule 100100 XML](evidence/Scenario-1/S1_04_Custom_Rule_100100.png)
  - ![Wazuh Alert Rule 100100](evidence/Scenario-1/S1_03_Wazuh_Alert_Rule_100100.png)
  - ![Wazuh Dashboard Network Scan Alert](evidence/Scenario-1/S1_05_Wazuh_Dashboard_Network_Scan_Alert.png)

---

### Scenario 2: SSH Authentication-Failure Simulation (Hydra)
- **Command Executed:**
  ```bash
  hydra -l ubuntu -P ~/learning/ssh-passwords.txt -t 2 -f ssh://192.168.36.131
  ```
- **Detection:** Monitored via `/var/log/auth.log`, generating built-in Wazuh alerts `5760` (Level 5) and `2502` (Level 10). Hydra recovered zero valid credentials.
- **Evidence:**
  - ![SSH Brute Force Hydra](evidence/Scenario-2/S2_01_SSH_Brute_Force_Hydra.png)
  - ![Wazuh Auth Log Config](evidence/Scenario-2/S2_01_Wazuh_Auth_Log_Config.png)
  - ![SSH Failed Auth Ubuntu](evidence/Scenario-2/S2_02_SSH_Failed_Auth_Ubuntu.png)
  - ![Wazuh SSH Authentication Alert](evidence/Scenario-2/S2_03_Wazuh_SSH_Authentication_Alert.png)
  - ![Wazuh Dashboard SSH Alert](evidence/Scenario-2/S2_04_Wazuh_Dashboard_SSH_Alert.png)

---

### Scenario 3: Windows SMB2 Authentication-Failure Simulation (Hydra)
- **Command Executed:**
  ```bash
  hydra -l vatsal -P ~/learning/ssh-passwords.txt -t 2 -f smb2://192.168.36.1
  ```
- **Detection:** Generated Windows Security Event ID `4625`, triggering Wazuh rules `60122` and `60105` (Level 5). Hydra recovered zero valid credentials.
- **Evidence:**
  - ![Wazuh Windows Agent Active](evidence/Scenario-3/S3_04_Wazuh_Windows_Agent_Active.png)
  - ![Windows SMB Brute Force Hydra](evidence/Scenario-3/S3_01_Windows_SMB_Brute_Force_Hydra.png)
  - ![Windows Event 4625](evidence/Scenario-3/S3_02_Windows_Event_4625.png)
  - ![Windows 4625 Details](evidence/Scenario-3/S3_03_Windows_4625_Details.png)
  - ![Wazuh Windows 4625 Alert](evidence/Scenario-3/S3_04_Wazuh_Windows_4625_Alert.png)
  - ![Wazuh Dashboard Windows Failed Logon](evidence/Scenario-3/S3_05_Wazuh_Dashboard_Windows_Failed_Logon.png)

---

### Scenario 4: Encoded PowerShell Execution via WinRM
- **Activity:** Executed a harmless encoded PowerShell marker (`Write-Output 'S4-ENCODED-2026'`) over Evil-WinRM.
- **Detection:** Captured by Sysmon Event ID 1 (`wsmprovhost.exe` spawning `PowerShell.EXE -EncodedCommand`), firing custom Rule `100102` (Level 10).
- **Evidence:**
  - ![Remote Encoded PowerShell](evidence/Scenario-4/S4_01_Remote_Encoded_PowerShell.png)
  - ![Sysmon Encoded PowerShell](evidence/Scenario-4/S4_02_Sysmon_Encoded_PowerShell.png)
  - ![Wazuh Encoded PowerShell Alert](evidence/Scenario-4/S4_03_Wazuh_Encoded_PowerShell_Alert.png)
  - ![Wazuh Dashboard Encoded PowerShell](evidence/Scenario-4/S4_04_Wazuh_Dashboard_Encoded_PowerShell.png)

---

### Scenario 5: CertUtil Encoding Activity via WinRM
- **Commands Executed:**
  ```powershell
  Set-Content -Path .\S5-test.txt -Value "SIEM LAB - harmless LOLBin test"
  certutil.exe -encode .\S5-test.txt .\S5-test.b64
  ```
- **Detection:** Captured by Sysmon Event ID 1 (`wsmprovhost.exe` spawning `CertUtil.exe -encode`), firing custom Rule `100103` (Level 10).
- **Evidence:**
  - ![CertUtil Remote Execution](evidence/Scenario-5/S5_01_CertUtil_Remote_Execution.png)
  - ![Sysmon CertUtil Process Create](evidence/Scenario-5/S5_02_Sysmon_CertUtil_Process_Create.png)
  - ![Wazuh CertUtil Alert](evidence/Scenario-5/S5_03_Wazuh_CertUtil_Alert.png)
  - ![Wazuh Dashboard CertUtil Alert](evidence/Scenario-5/S5_04_Wazuh_Dashboard_CertUtil_Alert.png)

---

### Scenario 6: Scheduled Task Creation via WinRM
- **Activity:** Created a test scheduled task remotely over WinRM.
- **Detection:** Logged as Windows Security Event ID `4698` and alerted in Wazuh under Rule `60228` (Level 4).
- **Evidence:**
  - ![Kali WinRM Scheduled Task Creation](evidence/Scenario-6/S6_01_Kali_WinRM_Scheduled_Task_Creation.png)
  - ![Windows Event 4698](evidence/Scenario-6/S6_02_Windows_Event_4698.png)
  - ![Wazuh Dashboard Scheduled Task Alert](evidence/Scenario-6/S6_04_Wazuh_Dashboard_Scheduled_Task_Alert.png)

---

### Scenario 7: Linux File Integrity Monitoring — File Modification
- **Target File:** `/etc/siem-lab-s7-test.conf`
- **Detection:** Modifying the monitored file over SSH triggered Wazuh Syscheck FIM Rule `550` (Level 7) alongside `5402` (Level 3).
- **Evidence:**
  - ![Kali Remote File Modification](evidence/Scenario-7/S7_01_Kali_Remote_File_Modification.png)
  - ![Kali SSH File Modification](evidence/Scenario-7/S7_01_Kali_SSH_File_Modification.png)
  - ![Wazuh FIM File Modification Alert](evidence/Scenario-7/S7_02_Wazuh_FIM_File_Modification_Alert.png)
  - ![Wazuh Dashboard FIM Alert](evidence/Scenario-7/S7_03_Wazuh_Dashboard_FIM_Alert.png)

---

### Scenario 8: Linux Privilege-Related Command Execution
- **Command Executed:**
  ```bash
  sudo find /tmp -maxdepth 0 -exec id \;
  ```
- **Detection:** Logged via Linux authentication/sudo telemetry and alerted under Wazuh Rule `5402` (Level 3).
- **Evidence:**
  - ![Kali SSH Privilege Escalation](evidence/Scenario-8/S8_01_Kali_SSH_Privilege_Escalation.png)
  - ![Wazuh Privilege Escalation Alert](evidence/Scenario-8/S8_02_Wazuh_Privilege_Escalation_Alert.png)
  - ![Wazuh Dashboard Privilege Escalation](evidence/Scenario-8/S8_03_Wazuh_Dashboard_Privilege_Escalation.png)

---

### Scenario 9: Linux File Integrity Monitoring — New File Creation
- **Target File:** `/tmp/siem-lab-s9-test.txt`
- **Detection:** Creating the file in a monitored directory triggered Wazuh Syscheck FIM Rule `554` (Level 5) and `5402` (Level 3).
- **Evidence:**
  - ![Kali SSH Suspicious File Creation](evidence/Scenario-9/S9_01_Kali_SSH_Suspicious_File_Creation.png)
  - ![Wazuh FIM File Creation Alert](evidence/Scenario-9/S9_02_Wazuh_FIM_File_Creation_Alert.png)
  - ![Wazuh Dashboard FIM Alert](evidence/Scenario-9/S9_03_Wazuh_Dashboard_FIM_Alert.png)

---

### Scenario 10: Multi-Stage Attack Correlation (Principal Result)
- **Attack Chain:**
  1. Failed Windows logon (`Rule 60122`, Level 5)
  2. Remote encoded PowerShell execution via WinRM (`Rule 100102` → correlated into `Rule 100104`, Level 12)
  3. Scheduled task creation (`Rule 60228` → correlated into `Rule 100105`, Level 14):
     ```powershell
     schtasks.exe /Create /TN "SIEM-Lab-S10-MultiStage" /TR "cmd.exe /c echo SIEM-LAB-S10-MULTISTAGE" /SC ONLOGON /F
     ```
- **Detection:** Chained stateful correlation escalated individual medium/low alerts into a high-priority **Level 14** alert (`Rule 100105`).
- **Evidence:**
  - ![Failed Windows Logon](evidence/Scenario-10/S10_01_Failed_Windows_Logon.png)
  - ![Encoded PowerShell](evidence/Scenario-10/S10_02_Encoded_PowerShell.png)
  - ![Scheduled Task Creation](evidence/Scenario-10/S10_03_Scheduled_Task_Creation.png)
  - ![Wazuh Multi-Stage Correlation Alert](evidence/Scenario-10/S10_04_Wazuh_MultiStage_Correlation_Alert.png)
  - ![Wazuh Dashboard Multi-Stage Correlation](evidence/Scenario-10/S10_05_Wazuh_Dashboard_MultiStage_Correlation.png)

---

## 5. Investigation & CLI Validation Commands

```bash
# Verify Wazuh manager service status
sudo systemctl status wazuh-manager --no-pager

# Verify connected endpoint agents
sudo /var/ossec/bin/agent_control -lc

# Inspect deployed custom correlation rules
sudo sed -n '/id="100102"/,/<\/rule>/p' /var/ossec/etc/rules/local_rules.xml
sudo sed -n '/id="100103"/,/<\/rule>/p' /var/ossec/etc/rules/local_rules.xml
sudo sed -n '/id="100104"/,/<\/rule>/p' /var/ossec/etc/rules/local_rules.xml
sudo sed -n '/id="100105"/,/<\/rule>/p' /var/ossec/etc/rules/local_rules.xml

# Query Level 14 multi-stage correlation alerts from alerts.json
sudo jq -r 'select(.agent.name=="WIN11-HOST" and .rule.id=="100105") | [.timestamp,.rule.level,.rule.description] | @tsv' /var/ossec/logs/alerts/alerts.json
```

---

## 6. Key Engineering Takeaways & Limitations

- **Context Reduces Noise:** PowerShell, CertUtil, and `schtasks.exe` are legitimate Windows binaries. Filtering on parent process (`wsmprovhost.exe`) and suspicious arguments (`-EncodedCommand`, `-encode`) isolates remote administrative/adversary execution from routine local scripts.
- **Stateful Correlation Prioritizes Triage:** Linking a failed logon (`60122`) + encoded PowerShell (`100102`) + scheduled task (`60228`) into Rule `100105` (Level 14) surfaces complete attack chains above isolated alerts.
- **Lab Scope & Limitations:** All tests were controlled simulations using benign markers (`Write-Output 'S4-ENCODED-2026'`, harmless text encoding, and non-malicious scheduled tasks). Custom rules `100104` and `100105` do not define an explicit `timeframe` attribute in `local_rules.xml` and would require baseline tuning and timeframe scoping before production deployment.
