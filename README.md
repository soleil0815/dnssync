# DNS Sync – DNS records for Macs in Synology Directory Server

**English** · [Deutsch](README.de.md)

Windows computers register themselves in the domain's DNS, Macs do not. DNS Sync reads the
Synology DHCP leases, finds the domain-joined Macs and keeps their A and PTR records up to
date. No reservations needed.

> **Note:** DNS Sync is new and has been tried on few devices so far. Please run it in audit mode
> for a few days first and back up your Directory Server beforehand.

## Requirements

- DSM 7.0 or later, Intel/AMD (`x86_64`)
- Synology Directory Server, DNS Server and DHCP Server on the same NAS
- Macs with a computer account in the domain, in the same network as the NAS

## Installation

1. Download the `.spk` file from [Releases](https://github.com/soleil0815/dnssync/releases) and choose
   it in **Package Center → Manual Install**.
2. Once via SSH: `sudo /var/packages/DNSSync/target/bin/dnssync setup`
3. **Control Panel → Task Scheduler → Create → Scheduled Task → User-defined script**:
   user `root`, daily, every 5 minutes, first run 00:00, last run **23:55**
   (DSM suggests 00:55), script `/usr/local/dnssync/dnssync worker`
4. Run the task once and open **DNS Sync** from the main menu.

Steps 2 and 3 are needed because DSM does not give packages root privileges.

## Audit mode

DNS Sync always starts in audit mode: it only shows what it would change. You can go live
only after a successful check.

## Protection rules (built in)

- Only Macs with a computer account in the domain, nothing else.
- Domain controllers, the NAS and Windows computers are never touched.
- Only records created by DNS Sync are deleted automatically. If a foreign record is in the
  way, nothing happens for that Mac until an administrator approves exactly that change.
  Several Macs can be selected and approved together.
- A known Mac showing up with a new MAC address needs approval, too.
- If the protected addresses cannot be determined, the run is aborted.
- Records stay in place while a Mac is off.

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
