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

## Where the project stands

Read [lab/00-feuille-de-route.md](lab/00-feuille-de-route.md) first: its header section
carries the live progress and what to do at the start of a session. This block holds only
the identifiers, which change rarely.

**As of 2026-12-22 the lab lives on AWS, not on VMware**, and it is in state
`20-vulnerable`: domain deployed, directory populated, all six vulnerability scenarios
applied. The VMware topology above remains the reference design and the report's primary
narrative; it has not been built.

**The running directory is no longer pristine `20-vulnerable`.** The phase-3 attack
session of 2026-12-22 (18:13–18:25 UTC) wrote to it: `l.fontaine` was added to
`GG_Helpdesk` *and* to `GG_IT_Admins`, `t.dubois`'s password was reset to
`Pfa-Lab-Dubois-2026!` (the original is lost), and two ACEs were added to
`GG_IT_Admins`. **Before the phase-4 / `30-corrige` comparison, relaunch from
`ami-0776ebb2558d996a3`** — on AWS that means terminating and launching a new instance
with `--private-ip-address 10.10.10.10`, not a snapshot revert. `lab/06-etats-du-lab.md`.

| | |
|---|---|
| Account / region | `846367171758` · `us-east-1` (Learner Lab, 4-hour sessions) |
| VPC / subnet | `vpc-05dd77cbee38217ad` · `subnet-0793601c4768ddcc3` |
| DC01 | `i-0259a18e53fdb9257` · `10.10.10.10` |
| WS01 / WS02 | `i-02fe8b5516f00ec10` · `i-02b25b67049e46a3d` |
| KALI01 (Ubuntu 24.04) | `i-0055b161b4dcc7115` · `10.10.10.100` · the only SSM entry point |
| AMI `10-lab-sain` | `ami-065c0790ef6a772e7` |
| AMI `20-vulnerable` | `ami-0776ebb2558d996a3` |
| AMI `30-corrige` | `ami-0167f6ef1320f44fb` |

Instance ids and private IPs survive a session restart; **KALI01's public IP does not**.
`Start Lab` restarts the instances by itself — no `terraform apply`, no `start-instances`
— and AWS hands KALI01 a *new* public IP, since it uses `associate_public_ip_address`
and not an EIP. Read it back with `describe-instances`. AMI registry and the restore
procedure, which is *not* a snapshot revert on AWS:
[lab/06-etats-du-lab.md](lab/06-etats-du-lab.md).

### Traps this project has already hit

Each cost real time; all are fixed in the code, listed so they are not reintroduced.

- **`[ordered]@{ 1 = ... }`** — an OrderedDictionary indexed with an *integer* resolves by
  **position**, not by key. `$d[1]` returns the second entry. Use string keys.
- **`Set-StrictMode -Version Latest`** is set in `scripts/00-common.ps1`. Three common
  reads become terminating errors, all three verified on the machine: `$null.Prop`,
  `$obj.MissingProp` (including via `$obj.$varName`), and **`@().Prop` on an *empty*
  array**. The last is the nastiest — it fires only when a query returns nothing, i.e.
  exactly when a hardening check passes, so a verifier written naively crashes on the
  state it is meant to validate and succeeds on the vulnerable one. Worse, the AD cmdlets
  omit an attribute from the returned object when it holds no value **even when
  `-Properties` asked for it**. Use `Get-LabProperty` / `Get-LabValues` from
  `scripts/04-durcissement/00-commun-durcissement.ps1`.
- **`powershell.exe -File script.ps1 -Only 5,6`** passes `"5,6"` as one string, which casts
  to the integer `56` (comma read as a thousands separator). Declare such parameters
  `[string[]]` and split them yourself.
- **A `.rdp` file accepts no comments**, needs CRLF endings and UTF-16 LE with BOM. A `;`
  line yields *An error occurred while loading from file*.
- **A mandatory `[string]` parameter rejects the empty string.** `Write-LabLog ''` needs
  `[AllowEmptyString()]`.
- **Member servers close 135/139/445 by default**, which silently blocks every lateral
  movement tool. `scripts/00-infra/Set-MemberFirewall.ps1` opens them by GPO — healthy
  baseline, *not* a vulnerability.
- **AWS refuses ED25519 key pairs on Windows AMIs**; the Administrator password is
  encrypted with the public key, so RSA is required.
- **Clock skew on the host** produces `AuthFailure` on EC2 calls while
  `sts get-caller-identity` still succeeds. `scripts/Repair-HostClock.ps1`.
- **Native executables under `$ErrorActionPreference = 'Stop'`** (`auditpol`,
  `wevtutil`, `pdflatex`) turn any stderr line into a terminating `NativeCommandError`
  even on exit code 0 — and `2>&1` **causes** the problem rather than avoiding it, by
  wrapping each line in an ErrorRecord and setting `$?` to `$false`. Flip the preference
  to `'Continue'` around the call and judge success on `$LASTEXITCODE` alone.
- **An AMI is a template, not a snapshot.** Restoring `20-vulnerable` means terminating
  the instance and launching a new one with `--private-ip-address 10.10.10.10`; the
  instance id changes. `lab/06-etats-du-lab.md`.
- **`terminate-instances` returns before the private IP is free.** Launching the
  replacement immediately fails with `InvalidIPAddress.InUse: Address 10.10.10.10 is in
  use` — the dying instance still holds the ENI while in `shutting-down`. The
  `aws ec2 wait instance-terminated` between the two calls is mandatory, not cosmetic.
  Pass `--key-name pfa-lab-key` on the relaunch as well, or the Administrator password
  can no longer be decrypted.
- **The Learner Lab session expires after 4 hours** and attaches an explicit-deny policy
  `voc-cancel-cred`: every EC2 call returns `UnauthorizedOperation` and the instances are
  stopped. `aws sts get-caller-identity` **still succeeds on dead credentials**, because
  it needs no permission — always test with `ec2 describe-instances` instead.
- **Exactly one source IP may reach KALI01 over SSH**, `my_ip_cidr` in
  `infra/aws/terraform.tfvars`. When a dynamic ISP address changes, SSH hangs with no
  message; ICMP is blocked as well, so `ping` proves nothing either way. Compare with
  `curl -s https://checkip.amazonaws.com`, or sidestep the allowlist entirely:
  `aws ssm start-session --region us-east-1 --target <kali-id>` then `sudo -iu ubuntu`.
- **Impacket's commands are `GetNPUsers.py`, `GetUserSPNs.py`, `secretsdump.py`** — the
  `impacket-*` prefix is Debian/Kali packaging only, and KALI01 installs from PyPI via
  pipx. If pipx reports the package installed but `/usr/local/bin` has no scripts, the
  app-exposure step was skipped: rerun with
  `sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install --force impacket`.
- **KALI01 is an Ubuntu 24.04, not a Kali.** It preinstalls no offensive tooling: every
  tool present was installed by the `user-data` script or by hand. Adding one means
  `sudo PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install <pkg>` — without
  those two variables pipx installs under `/root/.local/` and the binary is invisible
  from the `ubuntu` shell. `bloodyAD` was added this way on 2026-12-22.
- **`netexec -k --use-kcache` fails where Impacket succeeds.** Against DC01 with a valid
  forged TGT it returned `STATUS_MORE_PROCESSING_REQUIRED`, while
  `secretsdump.py -k -no-pass` worked with the same ccache. Never conclude an attack
  failed on a single tool's error — confirm with a second tool speaking the same protocol.
- **`session-manager-plugin.exe` is installed but not on `PATH`.** It lives at
  `C:\Program Files\Amazon\SessionManagerPlugin\bin\`. `aws ssm start-session` then fails
  with *SessionManagerPlugin is not found*, which reads like a missing install.
- **`t.dubois` is already a member of `GG_IT_Admins`** (`scripts/01-build-ad.ps1` l. 153),
  so the `WriteDacl` hop that `02-vulnerable/03-acl-dangereuses.ps1` grants him on that
  same group adds no privilege: step 3 of the designed 4-hop chain is redundant. Documented
  as an audit finding in `evidence/06-acl/notes.md`; **unresolved** whether to fix the build
  script (which would force a directory rebuild and a new AMI).
- **A blocked attack must `exit 2`, never `exit 0`.** Every phase has a branch for
  "the attack was blocked" (`RESULTAT ATTENDU`), and in five of them it returned 0,
  which the orchestrator maps to **`REUSSIE`**. On `30-corrige` the summary would
  therefore have shown the hardening as ineffective precisely where it worked — in
  the comparison table that *is* the point of chapter 7. Eleven sites fixed on
  2026-12-27 (`02` l. 102/184, `03` l. 217, `04` l. 113, `05` l. 107/139/189/224,
  `07` l. 87/119/159). The convention now sits on the orchestrator's `case`
  statement, which is the single source of truth.
- **`ETAT_LAB` is declarative, not detected.** The scripts stamp whatever you pass
  into every evidence header and into the loot filename; they never check the
  directory. Running on a dirty directory while the label still reads
  `20-vulnerable` produces evidence that asserts a state which was not true — not
  citable in the report. Restore first, then run.
- **`core.autocrlf` is `true` on this host, and Python writes CRLF.** Editing a
  `.sh` file with `io.open(p, 'w')` translates every `\n` to `\r\n`, and bash on
  KALI01 then fails with `$'\r': command not found` — a message that never names the
  real cause. It bit `campagne-complete.sh`, the one script transferred to KALI01
  every session. `.gitattributes` now pins `eol=lf` for `*.sh`, so a checkout always
  restores LF; when editing such a file from Python anyway, pass `newline=''`.
- **A 32-line terminal is the real constraint on the video, not the attack.**
  `nmap -sV` with three NSE scripts over three hosts returns ~100 lines,
  `ldapsearch` over all accounts ~200, and a single `$krb5tgs$23$` hash is
  **1800 characters — fifteen terminal rows for one roasted account**. The
  decisive line scrolls off before the eye catches it, and `02-monter.sh`
  time-scales each segment onto its second budget, so a 200-line scroll becomes
  an unreadable blur. `00-commun.sh` therefore bounds **the screen only**:
  `LIGNES_ECRAN` (12) caps the line count and names the withheld remainder,
  `LARGEUR_ECRAN` (118) truncates each line so none wraps. **`_ecran` sits
  downstream of the `tee`, never upstream** — the evidence file keeps the full
  raw output, which is what the report cites. Four named filters
  (`filtre_ports`, `filtre_ldif`, `filtre_hashcat`, `filtre_motdepasse`) handle
  the steps where the decisive line is not among the first twelve; set
  `ECRAN_FILTRE=<name>` immediately before the `trace` call, which consumes it
  and resets it. They are **functions, not strings**, so `trace` pipes through
  `$ECRAN_FILTRE` without `eval`. `filtre_motdepasse` keeps the head *and the
  tail* of the line because hashcat prints the cracked password **last**, behind
  the hash — a width truncation would delete the one thing the video exists to
  show. `trace` still reads `PIPESTATUS[0]`: a `grep` that matches nothing
  returns 1, and judging on `$?` would report a passing hardening check as a
  failed attack.
- **The Windows AMI data sources use `most_recent = true`.** Amazon republishes those
  images monthly, and an AMI cannot change in place — so the next `terraform apply` after
  a republish would have **destroyed and recreated DC01**, directory and all. The four
  instances now carry `lifecycle { ignore_changes = [ami] }`. Deliberate reimaging is
  `terraform apply -replace=aws_instance.dc01`.


## Host constraints already decided — do not re-propose alternatives

- **15,7 Go of host RAM.** The 4 VMs never run simultaneously except for the lateral-movement phase. The phase-by-phase table in the lab doc is the allocation plan. BloodHound analysis runs **offline on Kali alone** from collected JSON.
- **`C:` has ~42 Go free.** VMs live in `D:\VMs\` (136 Go free). That directory does not exist yet.
- **The host runs Windows 11 Home**, which has no domain-join capability. Never suggest making the physical host a domain member or the third Windows box — that role is `WS02`.
- **Workstations are Windows 10, deliberately.** Windows 11 needs a TPM, and a vTPM on VMware Workstation 17 forces whole-VM encryption (breaks portability, bloats snapshots). Win10 behaves identically for Kerberoasting / AS-REP / ACL abuse.
- **VBS / Memory Integrity is enabled on the host**, so VMware 17.6.1 runs on top of the Windows Hypervisor Platform: slower I/O, no nested virtualization. Disabling it is documented as optional; assume it is still on.

## Rules that silently break an AD lab

- **One DNS server, `10.10.10.10`, on every domain machine including Kali.** No public resolver as secondary — as soon as Windows falls back to it, `_ldap._tcp.dc._msdcs.pfa.local` fails and domain join or Kerberos enumeration dies with a misleading error.
- **Kerberos rejects a skew over 5 minutes.** Sync Kali at the start of every test
  session, otherwise roasting returns `KRB_AP_ERR_SKEW`. On the AWS deployment
  `ntpdate` is gone (Ubuntu 24.04): use `sudo chronyc -a makestep`, which syncs against
  the AWS time service at `169.254.169.123` — as does DC01, so both stay accurate.
  `scripts/03-attaques/00-commun.sh` checks the skew against the DC and aborts over 120 s.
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
sudo chronyc -a makestep                                      # do this first, every session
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

Sources in `rapport/`. Build with **`rapport/build.ps1`** (three `pdflatex` passes),
never `latexmk`: MiKTeX ships it as a Perl script and **Perl is not installed**, so it
fails with *could not find the script engine 'perl'*. `pandoc` is not installed either.

`main.tex` is modular — one file per chapter under `rapport/chapitres/`, pulled in by
`\input`. Its preamble guards on `iftex`, so it compiles under both `pdflatex` (default,
what `build.ps1` uses) and `xelatex`.

Two traps that cost time here:

- **MiKTeX writes warnings to stderr** (*"you have not checked for MiKTeX updates"*).
  Under `$ErrorActionPreference = 'Stop'`, PowerShell turns that into a terminating
  `NativeCommandError` even though the PDF was produced. `build.ps1` sets
  `'Continue'` around the native call; **pdflatex's exit code is not a reliable success
  signal** — test for `main.pdf` and grep `main.log` for `^!` instead.
- Raw tool traces go in `lstlisting` with `style=trace`, which maps accented characters
  and breaks long hash lines. Pasting them into a plain `verbatim` breaks the build on
  accents under `pdflatex`.

## Layout and conventions

- `tasks.md` — the assignment statement. Read-only reference; do not edit or reformat it.
- `lab/` — lab documentation, numbered `NN-topic.md` in deployment order.
- `infra/aws/` — Terraform for the optional AWS deployment of the same lab. Read `infra/aws/README.md` before touching it. VMware remains the primary environment; AWS is a second deployment target and a report chapter, not a replacement.
- `scripts/` - `00-infra/` (DC promotion, domain join, member firewall, RDP access),
  `01-build-ad.ps1` (healthy directory), `02-vulnerable/` (the misconfigurations,
  orchestrated by `Invoke-MakeVulnerable.ps1`) and `04-durcissement/` (seven fixes
  mirroring the six scenarios one-for-one, orchestrated by `Invoke-Harden.ps1`,
  verified by `Test-Durcissement.ps1` which scores 20 controls and exports CSV —
  run it on both states, the diff *is* the before/after evidence) — PowerShell, run
  on DC01, each dot-sourcing `00-common.ps1` and idempotent.
- **Attacks are run by hand, one command at a time — never by a script.** The working
  document is [lab/07-mode-operatoire-reconnaissance.md](lab/07-mode-operatoire-reconnaissance.md):
  each step gives the command alone, the output to expect and what it proves, because the
  student runs the intrusion himself and has to defend it before a jury.
  `scripts/03-attaques/` (bash, KALI01) never *discovers* anything: it **replays**
  what was done by hand, for the two uses where automation is the right answer — the
  `20-vulnerable` / `30-corrige` comparison, where strict equality of commands beats
  demonstration, and the demo video (`MODE_DEMO=1 ./campagne-complete.sh`, added
  2026-12-22 at the user's request). No phase hard-codes a credential: each writes what
  it actually extracted to a loot file and the next ones read it, so on `30-corrige` a
  phase deprived of its prerequisite reports `ROMPUE` naming the missing link instead of
  failing on an authentication with a misleading message. The summary's three states —
  `REUSSIE` / `ROMPUE` / `ECHEC(n)` — are not cosmetic: `ROMPUE` is what belongs in the
  report's comparison table, because the fix did not make the attack hard, it made it
  moot. Phases 5 and 7 **write to the directory**. Say which machine each command runs on.
- `scripts/05-video/` - the automated recording chain for deliverable 5, run on
  KALI01: `00-preparer.sh` (installs asciinema, agg, ffmpeg; checks clock and
  directory), `01-enregistrer.sh` (one `.cast` per phase), `02-monter.sh` (renders
  the 2-minute MP4). **The two minutes are guaranteed by construction**: each shot
  has a second budget summing to 120, and the script time-scales each segment onto
  its budget with `setpts`, so a 2 min 35 campaign and a 5-minute one yield the same
  montage. It records the terminal *stream*, not pixels, which removes the three
  traps of screen capture - QuickEdit freezing the output, an unreadable font after
  recompression, and a resolution that varies with the window. Everything runs on
  KALI01 because `ffmpeg` is not installed on the host and cannot be cleanly.
  `01-enregistrer.sh` passes `GARDER_BUTIN=1` from phase 2 on, since each shot is a
  separate invocation and the orchestrator otherwise wipes the loot between them;
  **that variable has exactly one legitimate use and this is it**.
- `evidence/` - raw output and screenshots, one folder per report chapter.
  Masking policy is in `lab/05-sequence-captures-deploiement.md`: private IPs,
  hostnames, resource IDs and `pfa.local` credentials **stay readable** - only the
  student's personal public IP and the AWS account ID are masked. Over-masking
  destroys the evidentiary value of a capture.
- `rapport/` — LaTeX sources. `main.tex` (preamble, title page, `\input` list),
  `chapitres/NN-sujet.tex`, `images/`, `build.ps1`. Target length **~50 pages**;
  the skeleton already compiles to 38. `rapport_exemple/` is a previous year's report
  kept as a style reference only — it is gitignored, read-only, and its
  entrepreneurship chapter is **deliberately not reproduced** (out of scope per
  `tasks.md`).
- Deliverable 3 means **anything done through a GUI must end up as a script** that reproduces it. When a step is performed by hand in the Server Manager or in `dsa.msc`, write the equivalent PowerShell before moving on.
- Every attack recorded for the report carries: the exact command, raw unedited output, a timestamp, and which snapshot it ran from.

## Scope

Attacks target only the isolated `10.10.10.0/24` host-only segment. Nothing in this project is ever pointed at the host's real network, the school network, or any external host.

The misconfigurations (SPN service accounts with weak passwords, dangerous ACLs, accounts without Kerberos pre-authentication, weak GPOs) are **the point of the lab**. Do not harden them outside the `30-corrige` snapshot.

`c:\Users\aitam\OneDrive\Documents\school\code_source` is sometimes an additional working directory. It is a separate, unrelated vulnerability-research workspace with its own `CLAUDE.md` and its own rules. Do not mix files, conventions or evidence between the two.
