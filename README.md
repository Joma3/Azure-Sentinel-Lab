# Azure Sentinel SOC: Cloud Monitoring for a Hybrid Lab

I extended my on-prem home lab (an Active Directory domain with a Splunk SIEM) into Microsoft's cloud security stack. The domain controller and workstation reported to **Microsoft Sentinel** through **Azure Arc**, **Entra ID** identity logs streamed in alongside them, and **Microsoft Defender for Endpoint** monitored the domain controller. The lab's 7 Splunk detections ran in Sentinel as **KQL** analytics rules, and all 7 fired in an attack simulation.

**Author:** Josh Mayo · **Completed:** December 2026

This repository presents the finished work. The Azure environment was torn down after validation.

![HomeLab alerts in the Microsoft Defender portal](docs/screenshots/06-homelab-alerts.png)
*Alerts from the KQL rules after the attack simulation.*

## Highlights

- **Hybrid monitoring:** connected two on-prem virtual machines to Azure with Azure Arc and collected their Windows Security, System and Sysmon events in Sentinel.
- **Identity monitoring:** streamed Entra ID sign-in and audit logs into Sentinel, then traced failed sign-ins and a privileged role change.
- **Endpoint detection:** onboarded the domain controller to Defender for Endpoint and confirmed it with Microsoft's detection test.
- **Detection:** moved 7 detections from Splunk (SPL) to Sentinel (KQL), mapped to MITRE ATT&CK.
- **Validation:** 7 of 7 rules fired. Test events reached Sentinel in under a minute on average.

## Architecture

```mermaid
flowchart LR
    subgraph OnPrem["On-prem lab · homelab.internal"]
        DC["DC01<br/>Windows Server 2025"]
        WS["WS01<br/>Windows 10"]
        SPL["Splunk Enterprise"]
    end
    subgraph Cloud["Microsoft cloud"]
        ARC["Azure Arc +<br/>Azure Monitor Agent"]
        ENTRA["Entra ID<br/>sign-in + audit logs"]
        LAW["Log Analytics workspace"]
        SEN["Microsoft Sentinel<br/>7 KQL rules"]
        MDE["Defender for Endpoint"]
        PORTAL["Microsoft Defender portal<br/>alerts · hunting"]
    end
    DC --> ARC
    WS --> ARC
    ARC --> LAW
    ENTRA --> LAW
    LAW --> SEN --> PORTAL
    DC -. endpoint telemetry .-> MDE --> PORTAL
    DC -.-> SPL
    WS -.-> SPL
```

## Microsoft Sentinel

Sentinel ran on a Log Analytics workspace and was connected to the Microsoft Defender portal, where I worked with alerts and hunting queries.

![Microsoft Sentinel overview](docs/screenshots/01-sentinel-overview.png)
*The Sentinel workspace just after setup, before any data arrived.*

## Data from the on-prem machines

| Source | Sentinel table | What it showed |
|---|---|---|
| Windows Security log | `SecurityEvent` | Logons, account and group changes, process creation, Kerberos activity |
| Windows System log | `Event` | Event logs being cleared |
| Sysmon | `Event` | Process, file and registry activity |
| Entra ID | `SigninLogs`, `AuditLogs` | Sign-ins and role changes |

Only the event IDs the detections and investigations needed were collected, which kept ingestion small.

![Arc-connected machines](docs/screenshots/03-arc-machines.png)
*DC01 and WS01 connected through Azure Arc.*

![Security events by host and event ID](docs/screenshots/03-securityevent.png)
*Windows Security events from both machines.*

![Sysmon events by host and event ID](docs/screenshots/03-event-sysmon.png)
*Sysmon events from both machines.*

## Identity monitoring with Entra ID

I created test users with different roles, simulated password guessing against a standard user, and granted then removed a Helpdesk Administrator role on another account. Both activities were traceable in Sentinel.

![Failed and successful sign-ins](docs/screenshots/02-signinlogs.png)
*Failed sign-ins (result 50126, invalid credentials) and a successful one (0). Source IP redacted.*

![Role change in the audit logs](docs/screenshots/02-auditlogs-role-changes.png)
*The role being added and removed.*

## Endpoint detection with Microsoft Defender

DC01 was onboarded to Defender for Endpoint through Defender for Servers. Microsoft's detection test raised the expected alert in the same queue as the Sentinel alerts.

![DC01 in the Defender device inventory](docs/screenshots/04-dc01-device-inventory.png)
*DC01 in the Defender device inventory.*

![Defender test alert](docs/screenshots/04-defender-test-alert.png)
*The Defender test alert above the Sentinel alerts.*

## Detections and validation

The rules are Sentinel versions of the detections in my [Splunk Investigation Lab](https://github.com/Joma3/Splunk-Investigation-Lab). I tested them on December 18, 2026 by simulating each technique on WS01. Each ID links to its KQL query.

| ID | Detection | MITRE ATT&CK | Severity | Simulated activity | Fired |
|----|-----------|--------------|----------|--------------------|-------|
| [HL-001](kql/HL-001-brute-force-single-account.kql) | Brute force against one account | T1110.001 | Medium | 6 bad passwords for one account | ✅ |
| [HL-002](kql/HL-002-password-spraying-single-source.kql) | Password spraying from one source | T1110.003 | High | 1 bad password on each of 4 accounts | ✅ |
| [HL-003](kql/HL-003-create-account.kql) | Account created | T1136.001 | Low | New local account | ✅ |
| [HL-004](kql/HL-004-user-added-to-administrators.kql) | User added to Administrators | T1098 | High | That account added to Administrators | ✅ |
| [HL-005](kql/HL-005-new-account-elevated-to-admin.kql) | New account elevated to admin | T1136.001, T1078.003 | High | HL-003 and HL-004 on the same account | ✅ |
| [HL-006](kql/HL-006-event-log-cleared.kql) | Event log cleared | T1070.001 | High | Application log cleared | ✅ |
| [HL-007](kql/HL-007-powershell-encoded-command.kql) | Encoded PowerShell command | T1059.001, T1027 | High | Harmless encoded command | ✅ |

### Example: the logic behind HL-005

A new account is common, and so is a change to the Administrators group. The same account doing both within three hours is much more suspicious, so this rule correlates the two events on the account's SID. Excerpt from the [full query](kql/HL-005-new-account-elevated-to-admin.kql):

```kql
SecurityEvent
| where EventID == 4720 or (EventID == 4732 and TargetSid == "S-1-5-32-544")
| extend AccountSid = iff(EventID == 4720, TargetSid, MemberSid)
| summarize EventIDs = make_set(EventID), FirstTime = min(TimeGenerated), LastTime = max(TimeGenerated)
    by Computer, AccountSid
| where array_length(EventIDs) >= 2 and LastTime - FirstTime <= 3h
```

### Splunk and Sentinel compared

| Topic | Splunk | Sentinel |
|---|---|---|
| Query language | SPL | KQL |
| Windows Security events | Index and sourcetype, wrapped in a macro | Dedicated `SecurityEvent` table |
| Process data from several sources | Common Information Model | Combined inside the query |
| Repeat alerts | Throttled per rule on chosen fields | Related alerts grouped into incidents |
| Top severity | Critical | High |

## Problems I worked through

| Problem | What resolved it |
|---|---|
| A Global Administrator account was refused access to the Sentinel settings in the Defender portal | Entra roles and Azure roles are separate. The account also needed the Owner role on the Azure subscription |
| Entra audit logs arrived in Sentinel but interactive sign-in logs did not | Confirmed the sign-ins existed in Entra, checked and re-saved the export settings, and generated new sign-ins. The logs then arrived |
| Sysmon kept stopping on WS01 and could not be uninstalled normally | Removed the broken service with SYSTEM rights, rebooted and reinstalled it |
| One of the 7 rules failed to deploy | Its query used `3h5m`, which is not a valid KQL time value. Changing it to `185m` fixed it |
| Alerts appeared, but the portal's incident list was empty | Queried the `SecurityAlert` and `SecurityIncident` tables directly, which showed the rules had fired and incidents existed |

## Open finding: repeat alerts from HL-007

HL-007 raised six alerts around the test run, where one was expected. A likely contributor is that the rule reads both Sysmon and Windows Security process events, which record the same process with differently formatted user names. Legitimate software running encoded PowerShell is another possibility. I did not confirm the cause before teardown. The next step would be to compare the command lines and parent processes across the alerts, then tune the rule.

## Tools used

Microsoft Sentinel · KQL · Azure Arc · Azure Monitor Agent · Log Analytics · Microsoft Entra ID · Microsoft Defender for Endpoint · Microsoft Defender for Cloud · Sysmon · Windows Server 2025 · Active Directory · MITRE ATT&CK
