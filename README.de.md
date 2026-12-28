# DNS Sync – DNS-Einträge für Macs im Synology Directory Server

[English](README.md) · **Deutsch**

Windows-Rechner tragen sich in einer Domäne selbst im DNS ein, Macs nicht. DNS Sync liest
die DHCP-Leases der Synology, findet die Macs der Domäne und hält deren A- und PTR-Einträge
aktuell. Reservierungen sind dafür nicht nötig.

> **Beta:** DNS Sync ist neu und bisher auf wenigen Geräten erprobt. Bitte erst einige Tage im
> Audit-Modus laufen lassen und den Directory Server vorher sichern.

![Übersicht im Audit-Modus: DNS Sync zeigt, welche Einträge es ändern würde](docs/images/audit.de.png)

<sub>Alle Bilder zeigen erfundene Beispieldaten.</sub>

## Voraussetzungen

- DSM 7.0 oder neuer, Intel/AMD (`x86_64`)
- Synology Directory Server, DNS Server und DHCP Server auf derselben NAS
- Macs mit Computerkonto in der Domäne, im selben Netz wie die NAS

## Installation Schritt für Schritt

Schritt 2 und 3 sind nötig, weil DSM fremden Paketen keine Root-Rechte gibt. Alle Befehle stehen
auch in der App unter **Einrichtung** zum Kopieren.

### 1. Paket installieren

1. Die Datei `DNSSync-x86_64-….spk` unter [Releases](https://github.com/soleil0815/dnssync/releases) herunterladen.
2. In DSM das **Paket-Zentrum** öffnen, oben rechts auf **Manuelle Installation** klicken und die Datei auswählen.
3. DSM weist darauf hin, dass das Paket nicht von Synology stammt. Mit **Zustimmen** fortfahren.

### 2. Einmal per SSH einrichten

1. SSH einschalten: **Systemsteuerung → Terminal & SNMP → SSH-Dienst aktivieren**.
2. Mit einem Administratorkonto anmelden, am Mac im Terminal, unter Windows in der Eingabeaufforderung:
   ```sh
   ssh dein-admin@ip-der-nas
   ```
3. Diesen Befehl ausführen und das Passwort des Administrators eingeben:
   ```sh
   sudo /var/packages/DNSSync/target/bin/dnssync setup
   ```
4. Danach kann SSH wieder ausgeschaltet werden.

### 3. Aufgabe anlegen

**Systemsteuerung → Aufgabenplaner → Erstellen → Geplante Aufgabe → Benutzerdefiniertes Skript**

| Feld | Eintrag |
| --- | --- |
| Aufgabe | `DNS Sync` |
| Benutzer | `root` |
| An folgenden Tagen ausführen | Täglich |
| Erste Ausführung | `00:00` |
| Häufigkeit | alle 5 Minuten |
| Letzte Ausführung | **`23:55`** (DSM schlägt 00:55 vor, dann liefe die Aufgabe nur eine Stunde am Tag) |
| Benutzerdefiniertes Skript | `/usr/local/dnssync/dnssync worker` |

Speichern, die Aufgabe in der Liste markieren und einmal auf **Ausführen** klicken.

### 4. Prüfen, ob alles passt

**DNS Sync** im Hauptmenü öffnen. Unter **Einrichtung** steht jetzt „eingerichtet und aktuell“, und der
**Selbsttest** zeigt überall einen grünen Haken.

![Selbsttest: alle Prüfungen mit grünem Haken](docs/images/selftest.de.png)

## Benutzung

### Erst nur zuschauen: Audit-Modus

DNS Sync startet immer im Audit-Modus und zeigt nur, was es ändern würde. Die Übersicht aktualisiert
sich alle 5 Minuten von selbst.

| Status | Bedeutung |
| --- | --- |
| **Stimmt** | Die Einträge sind richtig, nichts zu tun. |
| **Würde ändern** | Ein Eintrag fehlt oder ist veraltet. |
| **Freigabe nötig** | Ein fremder Eintrag ist im Weg, oder der Mac meldet sich mit einer neuen MAC-Adresse. |
| **Übersprungen** | Kein Mac der Domäne. Wird nie angefasst. |

### Scharf schalten

Passt die Übersicht ein paar Tage lang, auf **Scharf schalten …** klicken. Ab dann korrigiert DNS Sync
fehlende und eigene veraltete Einträge automatisch. Zurück in den Audit-Modus geht es jederzeit an
derselben Stelle. Bereits gemachte Änderungen bleiben dabei bestehen, sie stehen im **Protokoll**.

### Alte Einträge freigeben

Macs mit „Freigabe nötig“ einzeln oder zusammen auswählen und freigeben. Vorher zeigt DNS Sync genau,
was angelegt (+) und was gelöscht (−) wird. Das ist meist nur einmal pro Mac nötig.

![Mehrere Macs zusammen freigeben: Liste aller Änderungen vor dem Ausführen](docs/images/approve.de.png)

### Macs im VPN

Läuft der **VPN Server** von Synology mit OpenVPN auf derselben NAS, kann DNS Sync auch verbundene Macs
eintragen. Dazu unter **Einstellungen** „Macs im VPN einbeziehen“ einschalten und speichern.

- OpenVPN kennt nur den Benutzer, nicht das Gerät. DNS Sync fragt deshalb den Mac selbst nach seinem Namen.
- Antwortet er nicht, hilft eine Zuordnung unter „Namen von Hand zuordnen“, z. B. `vpn:anna-mac = macbook-anna`.
  Jeder zugeordnete Mac braucht einen eigenen VPN-Benutzer, sonst könnte ein anderes Gerät unter seinem
  Namen landen.
- Ein bekannter Mac braucht beim ersten Mal pro VPN-Benutzer eine Freigabe, zugeordnete Macs nicht.
- Nach dem Trennen entfernt DNS Sync seinen Eintrag, weil OpenVPN die Adressen schnell neu vergibt.
- Damit andere Geräte im Heimnetz den Mac erreichen, braucht der Router eine Route in das VPN-Netz über die NAS.
- Rückwärtseinträge gibt es nur, wenn im DNS Server eine Reverse-Zone für das VPN-Netz angelegt ist.

## Schutzregeln (fest eingebaut)

- Nur Macs mit Computerkonto in der Domäne, sonst nichts.
- Domänencontroller, die NAS und Windows-Rechner werden nie angefasst.
- Automatisch gelöscht wird nur, was DNS Sync selbst angelegt hat. Steht ein fremder Eintrag
  im Weg, passiert für diesen Mac nichts, bis ein Administrator genau diese Änderung freigibt.
  Mehrere Macs lassen sich zusammen auswählen und freigeben.
- Meldet sich ein bekannter Mac mit einer neuen MAC-Adresse, braucht das ebenfalls eine Freigabe.
- Lassen sich die geschützten Adressen nicht ermitteln, bricht der Lauf ab.
- Ist ein Mac aus, bleiben seine Einträge stehen. Ausnahme: eigene Einträge auf eine VPN-Adresse.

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
