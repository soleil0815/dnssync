# DNS Sync – DNS-Einträge für Macs im Synology Directory Server

[English](README.md) · **Deutsch**

Windows-Rechner tragen sich in einer Domäne selbst im DNS ein, Macs nicht. DNS Sync liest
die DHCP-Leases der Synology, findet die Macs der Domäne und hält deren A- und PTR-Einträge
aktuell. Reservierungen sind dafür nicht nötig.

> **Hinweis:** DNS Sync ist neu und bisher auf wenigen Geräten erprobt. Bitte erst einige Tage im
> Audit-Modus laufen lassen und den Directory Server vorher sichern.

## Voraussetzungen

- DSM 7.0 oder neuer, Intel/AMD (`x86_64`)
- Synology Directory Server, DNS Server und DHCP Server auf derselben NAS
- Macs mit Computerkonto in der Domäne, im selben Netz wie die NAS

## Installation

1. Die `.spk`-Datei unter [Releases](https://github.com/soleil0815/dnssync/releases) herunterladen und
   im **Paket-Zentrum → Manuelle Installation** auswählen.
2. Einmal per SSH: `sudo /var/packages/DNSSync/target/bin/dnssync setup`
3. **Systemsteuerung → Aufgabenplaner → Erstellen → Geplante Aufgabe → Benutzerdefiniertes
   Skript**: Benutzer `root`, täglich, alle 5 Minuten, erste Ausführung 00:00,
   letzte Ausführung **23:55** (DSM schlägt 00:55 vor), Skript `/usr/local/dnssync/dnssync worker`
4. Aufgabe einmal ausführen und **DNS Sync** im Hauptmenü öffnen.

Schritt 2 und 3 sind nötig, weil DSM Paketen keine Root-Rechte gibt.

## Audit-Modus

DNS Sync startet immer im Audit-Modus: Es zeigt nur, was es ändern würde. Scharf schalten
geht erst nach einer erfolgreichen Prüfung.

## Schutzregeln (fest eingebaut)

- Nur Macs mit Computerkonto in der Domäne, sonst nichts.
- Domänencontroller, die NAS und Windows-Rechner werden nie angefasst.
- Automatisch gelöscht wird nur, was DNS Sync selbst angelegt hat. Steht ein fremder Eintrag
  im Weg, passiert für diesen Mac nichts, bis ein Administrator genau diese Änderung freigibt.
  Mehrere Macs lassen sich zusammen auswählen und freigeben.
- Meldet sich ein bekannter Mac mit einer neuen MAC-Adresse, braucht das ebenfalls eine Freigabe.
- Lassen sich die geschützten Adressen nicht ermitteln, bricht der Lauf ab.
- Ist ein Mac aus, bleiben seine Einträge stehen.

## Aufbau

- **Dienst und Oberfläche** laufen als eingeschränkter Paket-Benutzer und können den DNS nicht ändern.
- **Der Abgleich** läuft als root aus `/usr/local/dnssync` (gehört nur root), lauscht nirgends
  und holt sich die Einstellungen beim Dienst ab. Die Schutzregeln stehen in diesem Teil.
  Es werden keine Passwörter gespeichert.

Grenzen: Rechnername und MAC-Adresse lassen sich in jedem Netz fälschen. Beim ersten Kontakt
vertraut DNS Sync dem Gerät, das sich mit dem Namen eines Domänen-Macs meldet.

## Probleme suchen

`sudo /usr/local/dnssync/dnssync check` macht einen Audit-Lauf auf der Konsole.

## Updates

Unter **Einstellungen → Automatische Updates** steht die Adresse für die Paketquelle. Nach
einem Update bittet die Oberfläche nur dann um ein erneutes `setup`, wenn sich der Root-Teil geändert hat.

## Entfernen

Steht auch in der App unter **Einrichtung**:

1. Die Aufgabe im Aufgabenplaner löschen.
2. `sudo /usr/local/dnssync/dnssync remove` (DNS-Einträge bleiben) oder
   `sudo /usr/local/dnssync/dnssync remove --records` (entfernt auch die Einträge, die DNS Sync
   selbst angelegt hat).
3. Das Paket deinstallieren.

## Selbst bauen

`./build.sh` (benötigt Go). Benutzung auf eigene Verantwortung. Lizenz: AGPL-3.0.
