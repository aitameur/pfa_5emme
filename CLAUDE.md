# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

---

## What this repository is

Not a software codebase. It is final-year coursework (*PFA 5ème année*), **Sujet 2 : Advanced Active Directory Penetration Testing** — the full statement is in `tasks.md`.

The work product is a **reproducible Active Directory attack lab plus the evidence trail of attacking it**. Code and scripts exist to rebuild the lab and to run/record attacks, not to ship an application. There is no build, no test suite, no CI.

Deliverables required by `tasks.md`: LaTeX report (PDF), technical documentation (architecture, screenshots, traces, proofs), source/scripts/configs sufficient to reproduce the lab, a slide deck, and a 2-minute video demo. Group of 3 max.

**All deliverables are written in French.** Default to French for anything that lands in the report, the docs or the slides.

## Lab topology — authoritative values

| VM | OS | vCPU | RAM | IP |
|---|---|---|---|---|
| `DC01` | Windows Server 2022 Desktop Experience (Eval 180 d) — AD DS + DNS | 2 | 3 Go | `10.10.10.10` |
| `WS01` | Windows 10 Enterprise (Eval 90 d), domain member | 2 | 3 Go | `10.10.10.20` |
| `WS02` | linked clone of WS01, domain member | 2 | 2 Go | `10.10.10.21` |
| `KALI01` | Kali Linux (prebuilt VMware image), attacker, not joined | 2 | 4 Go | `10.10.10.100` |
| host | Windows 11 Home — hypervisor only | — | — | `10.10.10.1` |

Domain `pfa.local` / NetBIOS `PFA`. Segment `10.10.10.0/24` on **VMnet2, Host-only, DHCP disabled**, static IPs. Kali has a second NIC on VMnet8 (NAT) for `apt` only.

**AWS variant.** The same topology is reproduced on EC2 under `infra/aws/` with three deviations forced by the platform, all documented there: WS01/WS02 run **Windows Server 2022** (AWS publishes no Windows client AMI), WS02 runs Server Core, and the VPC carries no broadcast or multicast — so Responder, ARP spoofing and mitm6 do not work there. Kerberoasting, AS-REP, ACL abuse, BloodHound, DCSync and ADCS behave identically. Budget ceiling for that account: 50 USD.

Rationale, per-phase RAM budget, deployment order and verification steps: [lab/01-architecture-lab.md](lab/01-architecture-lab.md). Keep that document and this table in sync.

## Host constraints already decided — do not re-propose alternatives

- **15,7 Go of host RAM.** The 4 VMs never run simultaneously except for the lateral-movement phase. The phase-by-phase table in the lab doc is the allocation plan. BloodHound analysis runs **offline on Kali alone** from collected JSON.
- **`C:` has ~42 Go free.** VMs live in `D:\VMs\` (136 Go free). That directory does not exist yet.
- **The host runs Windows 11 Home**, which has no domain-join capability. Never suggest making the physical host a domain member or the third Windows box — that role is `WS02`.
- **Workstations are Windows 10, deliberately.** Windows 11 needs a TPM, and a vTPM on VMware Workstation 17 forces whole-VM encryption (breaks portability, bloats snapshots). Win10 behaves identically for Kerberoasting / AS-REP / ACL abuse.
- **VBS / Memory Integrity is enabled on the host**, so VMware 17.6.1 runs on top of the Windows Hypervisor Platform: slower I/O, no nested virtualization. Disabling it is documented as optional; assume it is still on.

## Rules that silently break an AD lab

- **One DNS server, `10.10.10.10`, on every domain machine including Kali.** No public resolver as secondary — as soon as Windows falls back to it, `_ldap._tcp.dc._msdcs.pfa.local` fails and domain join or Kerberos enumeration dies with a misleading error.
- **Kerberos rejects a skew over 5 minutes.** Sync Kali to the DC at the start of every test session, otherwise roasting returns `KRB_AP_ERR_SKEW`.
- **Revert to the `20-vulnerable` snapshot before each test series.** Attacks leave locked accounts, cached tickets and log noise that contaminate the next run.
- **Take snapshots powered off** (a live snapshot also writes 3–4 Go of RAM to disk). Max 3 per VM, ~100 Go total budget on `D:`.
- Leave the Windows firewall **on** on DC01 and the workstations; the AD role opens what it needs.

Snapshot chain: `10-lab-sain` → `20-vulnerable` → `30-corrige`. The before/after comparison the subject asks for is produced by diffing results between `20-vulnerable` and `30-corrige`.

## Commands

### Driving the VMs

```bash
VMRUN="/c/Program Files (x86)/VMware/VMware Workstation/vmrun.exe"

"$VMRUN" list                                        # running VMs
"$VMRUN" start "D:\\VMs\\DC01\\DC01.vmx"             # add nogui to start headless
"$VMRUN" stop  "D:\\VMs\\DC01\\DC01.vmx" soft        # graceful shutdown
"$VMRUN" snapshot       "D:\\VMs\\DC01\\DC01.vmx" 20-vulnerable
"$VMRUN" revertToSnapshot "D:\\VMs\\DC01\\DC01.vmx" 20-vulnerable
"$VMRUN" listSnapshots  "D:\\VMs\\DC01\\DC01.vmx"
```

### Reaching the lab on AWS

No lab machine has a public IP. Access goes through **SSM Session Manager**, which
opens an outbound channel from KALI01 (the only instance carrying
`LabInstanceProfile`) and forwards a local port to a private one. No inbound
firewall rule is involved.

```powershell
# Terminal 1 - keep it open, wait for "Waiting for connections..."
aws ssm start-session --region us-east-1 --target <kali-instance-id> --document-name AWS-StartPortForwardingSessionToRemoteHost --parameters '{\"host\":[\"10.10.10.10\"],\"portNumber\":[\"3389\"],\"localPortNumber\":[\"13389\"]}'

# Terminal 2
mstsc scripts\00-infra\DC01-via-ssm.rdp
```

Full procedure, port map for WS01/WS02 and the `.rdp` format traps:
[scripts/00-infra/DC01-via-ssm.md](scripts/00-infra/DC01-via-ssm.md).

**Run scripts from `C:\lab\scripts` on the target, never from `\\tsclient\`.**
The `.rdp` file redirects the host drive so the repo is readable from DC01, but
executing over that share is fragile: Windows flags network files as untrusted,
and a dropped SSM tunnel aborts the script mid-run, leaving a half-built
directory. Copy first, unblock, then run:

```powershell
Copy-Item -Recurse -Force "\\tsclient\C\...\pfa_5emme\scripts" "C:\lab\scripts"
Get-ChildItem C:\lab\scripts -Recurse -Filter *.ps1 | Unblock-File
```

**Disable QuickEdit before any recorded session.** Clicking inside a PowerShell
console puts it in selection mode (title becomes `Select ...`) and **freezes all
output** until Esc is pressed. It will ruin a demo take.
`Set-ItemProperty HKCU:\Console QuickEdit 0` - applies to new consoles only.

### Health check of the lab

From KALI01:
```bash
sudo ntpdate 10.10.10.10                                      # do this first, every session
nmap -sV -p 53,88,135,139,389,445,464,636,3268,3389 10.10.10.10
ldapsearch -x -H ldap://10.10.10.10 -s base namingcontexts    # must return DC=pfa,DC=local
nxc ldap 10.10.10.10 -u <user> -p <pass>
```

From WS01:
```cmd
nslookup pfa.local
nltest /dsgetdc:pfa.local
```

### Report

`pdflatex`, `xelatex` and `latexmk` are installed on the host; **`pandoc` is not**. Build with `latexmk -pdf -xelatex <main>.tex` (xelatex for French typography and UTF-8 output of tool traces).

## Layout and conventions

- `tasks.md` — the assignment statement. Read-only reference; do not edit or reformat it.
- `lab/` — lab documentation, numbered `NN-topic.md` in deployment order.
- `infra/aws/` — Terraform for the optional AWS deployment of the same lab. Read `infra/aws/README.md` before touching it. VMware remains the primary environment; AWS is a second deployment target and a report chapter, not a replacement.
- `scripts/` - `00-infra/` (DC promotion, domain join, member firewall, RDP access),
  `01-build-ad.ps1` (healthy directory), `02-vulnerable/` (the misconfigurations,
  orchestrated by `Invoke-MakeVulnerable.ps1`), `03-attaques/` and `04-durcissement/`.
  Every script dot-sources `00-common.ps1` and is idempotent.
- `evidence/` - raw output and screenshots, one folder per report chapter.
  Masking policy is in `lab/05-sequence-captures-deploiement.md`: private IPs,
  hostnames, resource IDs and `pfa.local` credentials **stay readable** - only the
  student's personal public IP and the AWS account ID are masked. Over-masking
  destroys the evidentiary value of a capture.
- Not created yet: `report/` (LaTeX sources).
- Deliverable 3 means **anything done through a GUI must end up as a script** that reproduces it. When a step is performed by hand in the Server Manager or in `dsa.msc`, write the equivalent PowerShell before moving on.
- Every attack recorded for the report carries: the exact command, raw unedited output, a timestamp, and which snapshot it ran from.

## Scope

Attacks target only the isolated `10.10.10.0/24` host-only segment. Nothing in this project is ever pointed at the host's real network, the school network, or any external host.

The misconfigurations (SPN service accounts with weak passwords, dangerous ACLs, accounts without Kerberos pre-authentication, weak GPOs) are **the point of the lab**. Do not harden them outside the `30-corrige` snapshot.

`c:\Users\aitam\OneDrive\Documents\school\code_source` is sometimes an additional working directory. It is a separate, unrelated vulnerability-research workspace with its own `CLAUDE.md` and its own rules. Do not mix files, conventions or evidence between the two.
