# The attack chain

Written by `python -m redteam build`. Each step is one attacker move, tied to a
[MITRE ATT&CK](https://attack.mitre.org) technique, with the lab command, what it leaves
in the logs, and how to stop it. **Detected / blind** is measured against the rules of
[Detection-Lab](https://github.com/Yassinewex/Detection-Lab) and
[Cloud-SOC](https://github.com/Yassinewex/Cloud-SOC) by `python -m redteam coverage`.

**Score: 13 of 19 steps are caught by a rule I already have.** The rest are the blind spots this lab is meant to show.

## Initial foothold

_Get the first command running on an employee's computer, starting from the phishing email._

### The employee opens the attachment

**Spearphishing Attachment** · [T1566.001](https://attack.mitre.org/techniques/T1566/001/) · initial-access · ✅ detected · `document_or_script_starts_shell`

The attack starts with the email that Phishing-Analyzer flagged. An employee opens the attachment, a document with a macro, on their own workstation inside the lab.

```
Deliver a test document (invoice.docm) whose macro launches a harmless lab beacon, to the lab mailbox only.
```

**Leaves.** Sysmon 1: WINWORD.EXE is the parent of cmd.exe or powershell.exe

**Fix.** Block macros from the internet by Group Policy. Open attachments in Protected View.

### The macro runs the beacon

**Malicious File** · [T1204.002](https://attack.mitre.org/techniques/T1204/002/) · execution · ✅ detected · `document_or_script_starts_shell`

The user clicks "Enable content". The macro runs. From here the attacker has a foot on the machine.

```
The macro writes the lab beacon to %TEMP% and starts it.
```

**Leaves.** Sysmon 1: an Office program starts a child process from a user-writable folder; Sysmon 11: a file is written to %TEMP% just before

**Fix.** Attack Surface Reduction rule "Block Office from creating child processes". AppLocker on %TEMP%.

### PowerShell with a hidden, encoded command

**PowerShell** · [T1059.001](https://attack.mitre.org/techniques/T1059/001/) · execution · ✅ detected · `encoded_powershell`, `powershell_download`

The beacon calls back with PowerShell, started hidden and with a Base64 command so the real text does not show in a quick look.

```
powershell -nop -w hidden -enc <base64 of the lab beacon's check-in>
```

**Leaves.** Sysmon 1 / Security 4688: powershell.exe with -enc and -w hidden; PowerShell 4104: the decoded script block

**Fix.** Turn on Script Block Logging. Constrained Language Mode. Alert on -enc with -w hidden.

## Looking around the domain

_Learn the users, the groups and the paths to an administrator, as quietly as possible._

### List the domain accounts

**Account Discovery: Domain Account** · [T1087.002](https://attack.mitre.org/techniques/T1087/002/) · discovery · 🔴 blind spot

With one normal account, the attacker reads the whole directory over LDAP: every user, when they last changed their password, who never needs to pre-authenticate.

```
Get-ADUser -Filter * -Properties lastLogon,servicePrincipalName    # or ldapsearch from Linux
```

**Leaves.** Only an LDAP query, which looks like normal Windows traffic. Almost nothing stands out.

**Fix.** This is hard to see on logs alone. Watch for one host reading far more of the directory than usual.

### Find who can reach what

**Remote System Discovery** · [T1018](https://attack.mitre.org/techniques/T1018/) · discovery · 🔴 blind spot

The attacker maps the computers and the sessions, to find a short path from this account to a Domain Admin.

```
SharpHound.exe -c All    # collects users, groups, sessions and ACLs for BloodHound
```

**Leaves.** A burst of connections to many hosts, and a large LDAP read. No single event is an alert.

**Fix.** A real blind spot. Add an identity tool (Microsoft Defender for Identity) that reads the domain controller traffic, or honey accounts that should never be queried.

### Read the group memberships

**Permission Groups Discovery: Domain Groups** · [T1069.002](https://attack.mitre.org/techniques/T1069/002/) · discovery · 🔴 blind spot

The attacker lists the privileged groups to see which accounts are worth stealing.

```
Get-ADGroupMember 'Domain Admins'; Get-ADGroupMember 'Server Operators'
```

**Leaves.** LDAP reads again. Quiet.

**Fix.** Keep privileged groups small. Tier your admins so a workstation account can never reach them.

## Getting more passwords

_Turn one normal account into several, and reach a service or admin password._

### One password against every account

**Password Spraying** · [T1110.003](https://attack.mitre.org/techniques/T1110/003/) · credential-access · ✅ detected · `password_spray`

The attacker takes one common password and tries it once on every user, slowly, to avoid locking accounts. One tired employee is enough.

```
kerbrute passwordspray -d corp.local users.txt "Autumn2026!"
```

**Leaves.** Security 4625 (bad password) on many accounts from one source, then one 4624 that works

**Fix.** Long passphrases and MFA. A lockout policy. Alert on many 4625 across accounts from one host.

### Roast the accounts with no pre-auth

**AS-REP Roasting** · [T1558.004](https://attack.mitre.org/techniques/T1558/004/) · credential-access · 🔴 blind spot

Some accounts are set to not require Kerberos pre-authentication. For those, anyone can ask for a ticket and attack its password offline. (AS-REP roasting.)

```
Rubeus.exe asreproast /format:hashcat /outfile:asrep.txt
hashcat -m 18200 asrep.txt wordlist.txt
```

**Leaves.** Security 4768 with pre-auth type 0. Rare, but easy to miss without a rule.

**Fix.** A blind spot here. Turn pre-authentication back on for every account. A rule on 4768 with pre-auth 0 from an unusual host would close it.

### Roast the service accounts

**Kerberoasting** · [T1558.003](https://attack.mitre.org/techniques/T1558/003/) · credential-access · ✅ detected · `kerberoasting`

Service accounts have a name in the directory (an SPN). Any user can ask for their ticket, encrypted with weak RC4, and crack the service password offline. (Kerberoasting.)

```
Rubeus.exe kerberoast /outfile:spn.txt
hashcat -m 13100 spn.txt wordlist.txt
```

**Leaves.** Security 4769 with RC4 (0x17) for a service account, often many at once

**Fix.** Long random passwords (gMSA) for service accounts. Allow AES only. Alert on RC4 ticket bursts.

## Moving across the network

_Use the stolen credentials to jump from the first machine to a server, and gather more on the way._

### Read the passwords out of memory

**LSASS Memory** · [T1003.001](https://attack.mitre.org/techniques/T1003/001/) · credential-access · ✅ detected · `lsass_handle`, `lsass_memory_access`

On a machine where the attacker is now admin, they read LSASS, the process that holds the signed-in users' secrets, to collect hashes and tickets.

```
A credential tool opens lsass.exe and dumps it (run only on a lab machine you own).
```

**Leaves.** Sysmon 10: a handle to lsass.exe with read access from an unusual program

**Fix.** Credential Guard. Protected Process Light on LSASS. Alert on LSASS reads outside known tools.

### Re-use a hash without the password

**Pass the Hash** · [T1550.002](https://attack.mitre.org/techniques/T1550/002/) · lateral-movement · 🔴 blind spot

With an account's NTLM hash, the attacker signs in to another machine without ever knowing the password. (Pass the Hash.)

```
A tool opens an SMB session to SRV-FILE using the hash instead of the password.
```

**Leaves.** Security 4624 logon type 9, or an NTLM logon from a workstation to a server

**Fix.** A blind spot here. Windows Firewall between workstations, LAPS for local admin passwords, and a rule on NTLM where Kerberos is expected would catch it.

### Run a command on the server remotely

**Windows Remote Management** · [T1021.006](https://attack.mitre.org/techniques/T1021/006/) · lateral-movement · ✅ detected · `remote_powershell`

The attacker runs commands on the server over WinRM, which looks like normal remote admin.

```
Invoke-Command -ComputerName SRV-FILE -ScriptBlock { whoami; hostname }
```

**Leaves.** Security 4624 logon type 3 to WinRM, and wsmprovhost.exe starting child processes

**Fix.** Limit who may use WinRM. Just Enough Administration. Alert on wsmprovhost.exe spawning shells.

### Or run it through WMI

**Windows Management Instrumentation** · [T1047](https://attack.mitre.org/techniques/T1047/) · execution · ✅ detected · `remote_wmi_command`

As a second path, the attacker starts a process on the server through WMI.

```
wmic /node:SRV-FILE process call create 'cmd.exe /c whoami'
```

**Leaves.** Sysmon 1: WmiPrvSE.exe is the parent of the new process on the server

**Fix.** Alert on WmiPrvSE.exe spawning cmd or powershell. Restrict remote WMI by firewall.

## Taking the whole domain

_Reach every account in the domain, and show why this is the step that must never be missed._

### Pull every password hash from the domain controller

**DCSync** · [T1003.006](https://attack.mitre.org/techniques/T1003/006/) · credential-access · ✅ detected · `dcsync`

With the right rights, the attacker asks a domain controller to replicate the directory and hands over every account's hash, including krbtgt. (DCSync.) This is game over.

```
A replication tool asks DC01 for the secrets of the domain (run only in your lab).
```

**Leaves.** Security 4662 with the replication right (DS-Replication-Get-Changes) from a non-DC account

**Fix.** Only domain controllers should ever replicate. Alert on 4662 replication rights from anything else, at once. Rotate krbtgt twice if you suspect it happened.

### Forge a ticket that never expires

**Golden Ticket** · [T1558.001](https://attack.mitre.org/techniques/T1558/001/) · persistence · 🔴 blind spot

With the krbtgt hash, the attacker forges a Kerberos ticket for any user, valid for years. (Golden Ticket.) They can come back as a Domain Admin whenever they like.

```
A ticket tool builds a TGT from the krbtgt hash for a made-up admin (lab only).
```

**Leaves.** A TGT with an odd lifetime, or a ticket for a user that does not exist. Very hard to see.

**Fix.** A blind spot. Rotate the krbtgt password twice. Short ticket lifetimes. An identity tool that checks tickets against the directory is the real answer.

### Add a quiet account to the admins

**Account Manipulation: Privileged Account** · [T1098.007](https://attack.mitre.org/techniques/T1098/007/) · persistence · ✅ detected · `added_to_administrators`

To keep access without the forged ticket, the attacker drops an ordinary-looking account into a privileged group.

```
Add-ADGroupMember 'Domain Admins' -Members svc-backup2
```

**Leaves.** Security 4728 / 4732: a member added to a privileged group

**Fix.** Alert on every change to Domain Admins. Review privileged groups weekly against a known list.

## Staying in, and cleaning up

_Keep a way back in after the first access is gone, and try to hide the tracks._

### A scheduled task that calls home

**Scheduled Task** · [T1053.005](https://attack.mitre.org/techniques/T1053/005/) · persistence · ✅ detected · `scheduled_task_changed`, `scheduled_task_script`

The attacker leaves a scheduled task that runs the beacon every morning, so even a password reset does not lock them out.

```
schtasks /create /tn Updater /tr 'powershell -nop -w hidden -enc ...' /sc daily /st 08:00
```

**Leaves.** Security 4698: a scheduled task is created, with a PowerShell action

**Fix.** Alert on new scheduled tasks that run scripts. Review tasks on servers against a known list.

### A registry key that runs at logon

**Registry Run Keys / Startup Folder** · [T1547.001](https://attack.mitre.org/techniques/T1547/001/) · persistence · ✅ detected · `run_key`

As a second way back, the attacker adds a Run key so the beacon starts at every logon.

```
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /d '...'
```

**Leaves.** Sysmon 13: a value is written under a Run key

**Fix.** Alert on Run-key writes that point to scripts or user-writable folders.

### Wipe the security log

**Clear Windows Event Logs** · [T1070.001](https://attack.mitre.org/techniques/T1070/001/) · defense-evasion · ✅ detected · `event_log_cleared`, `other_log_cleared`

On the way out, the attacker clears the Windows Security log to slow down the investigation.

```
wevtutil cl Security    # clears the Security event log
```

**Leaves.** Security 1102: the audit log was cleared

**Fix.** Ship logs off the host in real time, so clearing the local copy changes nothing. Alert on 1102.
