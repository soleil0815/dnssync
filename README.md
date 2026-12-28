# DNS Sync – DNS records for Macs in Synology Directory Server

**English** · [Deutsch](README.de.md)

Windows computers register themselves in the domain's DNS, Macs do not. DNS Sync reads the
Synology DHCP leases, finds the domain-joined Macs and keeps their A and PTR records up to
date. No reservations needed.

> **Beta:** DNS Sync is new and has been tried on few devices so far. Please run it in audit mode
> for a few days first and back up your Directory Server beforehand.

![Overview in audit mode: DNS Sync shows which records it would change](docs/images/audit.en.png)

<sub>All images show made-up sample data.</sub>

## Requirements

- DSM 7.0 or later, Intel/AMD (`x86_64`)
- Synology Directory Server, DNS Server and DHCP Server on the same NAS
- Macs with a computer account in the domain, in the same network as the NAS

## Installation step by step

Steps 2 and 3 are needed because DSM does not give third-party packages root privileges. All commands
can also be copied from the **Setup** tab in the app.

### 1. Install the package

1. Download `DNSSync-x86_64-….spk` from [Releases](https://github.com/soleil0815/dnssync/releases).
2. Open **Package Center** in DSM, click **Manual Install** at the top right and choose the file.
3. DSM points out that the package is not from Synology. Continue with **Agree**.

### 2. Set up once via SSH

1. Turn on SSH: **Control Panel → Terminal & SNMP → Enable SSH service**.
2. Sign in with an administrator account, using Terminal on a Mac or the command prompt on Windows:
   ```sh
   ssh your-admin@ip-of-the-nas
   ```
3. Run this command and enter the administrator's password:
   ```sh
   sudo /var/packages/DNSSync/target/bin/dnssync setup
   ```
4. SSH can be turned off again afterwards.

### 3. Create the task

**Control Panel → Task Scheduler → Create → Scheduled Task → User-defined script**

| Field | Value |
| --- | --- |
| Task | `DNS Sync` |
| User | `root` |
| Run on the following days | Daily |
| First run time | `00:00` |
| Frequency | every 5 minutes |
| Last run time | **`23:55`** (DSM suggests 00:55, which would run the task for only one hour a day) |
| User-defined script | `/usr/local/dnssync/dnssync worker` |

Save, select the task in the list and click **Run** once.

### 4. Check that everything works

Open **DNS Sync** from the main menu. The **Setup** tab now says "set up and current", and the
**Self-test** shows a green check mark everywhere.

![Self-test: all checks with a green check mark](docs/images/selftest.en.png)

## Usage

### Just watch first: audit mode

DNS Sync always starts in audit mode and only shows what it would change. The overview refreshes
itself every 5 minutes.

| Status | Meaning |
| --- | --- |
| **Correct** | The records are right, nothing to do. |
| **Would change** | A record is missing or outdated. |
| **Needs approval** | A foreign record is in the way, or the Mac shows up with a new MAC address. |
| **Skipped** | Not a Mac in the domain. Never touched. |

### Go live

Once the overview has looked right for a few days, click **Go live …**. From then on, DNS Sync
corrects missing records and its own outdated ones automatically. You can return to audit mode at any
time in the same place. Changes already made stay in place; they are listed in the **Log**.

### Approve old records

Select the Macs marked "Needs approval" individually or together and approve them. Before that, DNS
Sync shows exactly what will be created (+) and deleted (−). Usually this is needed only once per Mac.

![Approving several Macs together: list of all changes before they are applied](docs/images/approve.en.png)

### Macs connected via VPN

If Synology's **VPN Server** runs OpenVPN on the same NAS, DNS Sync can also register connected Macs. Turn
on "Include Macs connected via VPN" under **Settings** and save.

- OpenVPN knows only the user, not the device. DNS Sync therefore asks the Mac itself for its name.
- If it does not answer, add an assignment under "Assign names manually", e.g. `vpn:anna-mac = macbook-anna`.
  Each assigned Mac needs its own VPN user; otherwise another device could end up under its name.
- A known Mac needs approval the first time it uses a VPN user; assigned Macs do not.
- After disconnecting, DNS Sync removes its record, because OpenVPN quickly reuses addresses.
- For other devices at home to reach the Mac, the router needs a route to the VPN network via the NAS.
- Reverse records are only created if DNS Server has a reverse zone for the VPN network.

## Protection rules (built in)

- Only Macs with a computer account in the domain, nothing else.
- Domain controllers, the NAS and Windows computers are never touched.
- Only records created by DNS Sync are deleted automatically. If a foreign record is in the
  way, nothing happens for that Mac until an administrator approves exactly that change.
  Several Macs can be selected and approved together.
- A known Mac showing up with a new MAC address needs approval, too.
- If the protected addresses cannot be determined, the run is aborted.
- Records stay in place while a Mac is off. Exception: its own records pointing to a VPN address.

## Design

- **Service and interface** run as a restricted package user and cannot change DNS.
- **The sync** runs as root from `/usr/local/dnssync` (owned by root only), listens nowhere and
  fetches its settings from the service. The protection rules live in this part. No passwords
  are stored.

Limits: host names and MAC addresses can be forged in any network. On first contact, DNS Sync
trusts the device that reports the name of a domain-joined Mac.

## Troubleshooting

`sudo /usr/local/dnssync/dnssync check` performs an audit run on the console.

## Updates

**Settings → Automatic updates** shows the address for the package source. After an update, the
interface asks for another `setup` only if the root part has changed.

## Removal

Also shown in the app under **Setup**:

1. Delete the task in Task Scheduler.
2. `sudo /usr/local/dnssync/dnssync remove` (keeps DNS records) or
   `sudo /usr/local/dnssync/dnssync remove --records` (also removes the records DNS Sync created
   itself).
3. Uninstall the package.

## Building

`./build.sh` (requires Go). Use at your own risk. License: AGPL-3.0.
