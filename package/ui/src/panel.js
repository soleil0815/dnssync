// SPDX-License-Identifier: AGPL-3.0-only
/* DNS Sync – Oberfläche. Reines DOM; alles, was von Geräten im Netz stammt,
 * wird ausschließlich als Text eingesetzt, nie als HTML. */
window.DNSSyncPanel = (function () {
    "use strict";

    var L = {
        de: {
            t_over: "Übersicht", t_test: "Selbsttest", t_set: "Einstellungen", t_log: "Protokoll", t_inst: "Einrichtung",
            audit: "Audit-Modus", live: "Scharf",
            auditText: "Es wird nur angezeigt, was sich ändern würde. Am DNS ändert sich nichts.",
            liveText: "Fehlende und eigene veraltete Einträge werden automatisch korrigiert.",
            goLive: "Scharf schalten …", goAudit: "Zurück in den Audit-Modus",
            goLiveQ: "DNS Sync darf dann DNS-Einträge für Macs in der Domäne anlegen und seine eigenen wieder ändern.\n\nBeim nächsten Lauf sofort: {0}. Auf Freigabe warten: {1}.\n\nDomänencontroller, die NAS und Windows-Rechner bleiben immer unberührt.",
            goLiveBtn: "Scharf schalten", cancel: "Abbrechen", run: "Jetzt prüfen", busy: "Prüfung läuft …",
            last: "Letzte Prüfung: {0}", never: "Noch nie geprüft",
            c_dev: "Gerät", c_ip: "Adresse", c_state: "Status", c_act: "DNS-Einträge", all: "Auch übersprungene Geräte zeigen ({0})",
            none: "Keine Macs aus der Domäne in den DHCP-Leases gefunden.", noresult: "Sobald die erste Prüfung gelaufen ist, stehen hier deine Macs.",
            abort: "Die letzte Prüfung wurde aus Sicherheitsgründen abgebrochen. Der Selbsttest zeigt, woran es liegt.",
            s_ok: "Stimmt", s_change_a: "Würde ändern", s_change_l: "Wird geändert", s_conflict: "Freigabe nötig", s_done: "Korrigiert", s_error: "Fehler", s_skip: "Übersprungen",
            r_foreign: "Hier steht ein Eintrag, den DNS Sync nicht angelegt hat.", r_newmac: "Dieser Mac meldet sich mit einer bisher unbekannten MAC-Adresse.",
            r_newvpn: "Dieser Mac meldet sich zum ersten Mal über diesen VPN-Benutzer.", r_vpnmulti: "Dieser VPN-Benutzer ist mehrfach verbunden. Welches Gerät der Mac ist, lässt sich nicht erkennen.", r_vpngone: "Nicht mehr per VPN verbunden, der eigene Eintrag wird entfernt.",
            r_noname: "Kein Name bekannt", r_notdomain: "Nicht in der Domäne", r_windows: "Windows trägt sich selbst ein", r_notmac: "Kein Mac",
            r_protected: "Geschützt: Domänencontroller oder NAS", r_ptrprotected: "Geschützt: Rückwärtseintrag gehört einem Server", r_cname: "Name ist ein Alias (CNAME)",
            r_duplicate: "Derselbe Mac ist schon über {0} erreichbar", r_changed: "Hat sich während der Prüfung geändert, nächster Versuch beim nächsten Lauf",
            r_limit: "Kommt beim nächsten Lauf dran", r_ad: "Computerkonto nicht lesbar", r_dns: "DNS nicht lesbar", r_write: "Änderung fehlgeschlagen",
            approve: "Diese Änderung freigeben", approved: "Freigegeben, wird ausgeführt …", approveAudit: "Freigeben geht erst nach dem Scharfschalten.",
            approveQ: "Genau diese Änderungen für {0} ausführen?", approveN: "Ausgewählte freigeben ({0})", approveNQ: "Genau diese Änderungen für {0} Macs ausführen?", selAll: "Alle auswählen", selOne: "{0} auswählen", selNew: "Macs mit unbekannter MAC-Adresse oder neuem VPN-Zugang sind bei „Alle“ nicht dabei. Prüfe sie einzeln.", stale: "{0} Änderungen waren nicht mehr aktuell und wurden nicht freigegeben. Bitte noch einmal ansehen.", src_bonjour: "Name per Bonjour", src_dhcp: "Name vom DHCP", src_map: "Name aus Zuordnung", src_cache: "Name gemerkt",
            foreign: "fremd",
            setupH: "Noch ein Schritt: Abgleich einrichten", offH: "Der Abgleich meldet sich nicht", oldH: "Der Abgleich ist veraltet",
            setupP: "Pakete dürfen in DSM keine Root-Rechte haben. Den DNS-Teil startet deshalb der Aufgabenplaner.",
            offP: "Prüfe im Aufgabenplaner, ob die Aufgabe aktiv ist, als root läuft und die letzte Ausführung auf 23:55 steht.",
            oldP: "Nach dem Update muss der Root-Teil einmal erneuert werden. Führe per SSH aus:",
            step1: "Einmal per SSH ausführen:", step2: "Systemsteuerung → Aufgabenplaner → Erstellen → Geplante Aufgabe → Benutzerdefiniertes Skript. Benutzer: root. Zeitplan: täglich, erste Ausführung 00:00, alle 5 Minuten, letzte Ausführung 23:55 (DSM schlägt hier 00:55 vor, dann liefe die Aufgabe nur eine Stunde am Tag). Skript:",
            i_state: "Root-Teil: ", i_none: "noch nicht eingerichtet", i_old: "veraltet, bitte Schritt 1 wiederholen", i_off: "eingerichtet, meldet sich gerade nicht", i_ok: "eingerichtet und aktuell",
            i_insH: "Installieren", i_step3: "Die Aufgabe einmal ausführen. Danach erscheinen die Macs in der Übersicht.",
            i_updH: "Nach einem Update", i_updP: "Hat sich der Root-Teil geändert, steht das hier und in der Übersicht. Dann genügt dieser Befehl per SSH, die Aufgabe bleibt unverändert:",
            i_remH: "Zurückbauen", i_remP: "In dieser Reihenfolge:", i_rem1: "Im Aufgabenplaner die Aufgabe für DNS Sync löschen.",
            i_rem2: "Per SSH den Root-Teil entfernen. Die DNS-Einträge bleiben dabei bestehen:", i_rem2b: "Oder zusammen mit allen Einträgen, die DNS Sync selbst angelegt hat:",
            i_rem3: "Im Paket-Zentrum DNS Sync deinstallieren.", i_remN: "Fremde Einträge, deren Entfernen du freigegeben hast, werden nicht wiederhergestellt. Sie stehen im Protokoll.",
            copy: "Kopieren", copied: "Kopiert",
            testP: "Prüft alles, was DNS Sync braucht, ohne etwas zu ändern.",
            k_tool: "samba-tool", k_vpn: "VPN-Verbindungen", k_conf: "Directory Server", k_leases: "DHCP-Leases", k_state: "Eigener Speicher", k_dns: "DNS-Zone", k_reverse: "Reverse-Zone", k_ad: "Computerkonten", k_protect: "Geschützte Adressen", k_server: "DNS-Server antwortet passend", k_bonjour: "Geräte mit Bonjour-Antwort",
            f_reverse: "Keine gefunden. Rückwärtseinträge werden ausgelassen.", f_bonjour: "Keines. Sind die Macs wach und im selben Netz?", f_leases: "Leer: ",
            f_server: "Der DNS-Server liefert etwas anderes als samba-tool: ",
            probeH: "Gerät nach seinem Namen fragen", probeP: "Fragt per Bonjour, so wie es der Abgleich tut.", lookH: "DNS-Eintrag nachschlagen", lookP: "Rechnername oder IP-Adresse. Gefragt wird der DNS-Server dieser NAS.",
            ask: "Fragen", noanswer: "Keine Antwort. Das Gerät schläft, ist aus oder kennt kein Bonjour.", noentry: "Kein Eintrag vorhanden.",
            ptr: "Rückwärtseinträge (PTR) mitpflegen", ptrP: "Damit zu einer IP-Adresse der richtige Name erscheint, z. B. im Druckserver.",
            vpn: "Macs im VPN einbeziehen (OpenVPN)", vpnP: "Für den VPN Server auf dieser NAS. Verbundene Macs sind dann unter ihrem Namen erreichbar. Nach dem Trennen verschwindet der Eintrag wieder.",
            mapH: "Namen von Hand zuordnen", mapP: "Nur nötig, wenn ein Mac anders heißt als sein Computerkonto oder im VPN nicht auf die Namensfrage antwortet. Eine Zeile je Gerät: „MAC-Adresse = Name“ oder „vpn:Benutzer = Name“. Nimm für jeden zugeordneten Mac einen eigenen VPN-Benutzer.",
            save: "Speichern", saved: "Gespeichert",
            updH: "Automatische Updates", updP: "Diese Adresse im Paket-Zentrum unter Einstellungen → Paketquellen → Hinzufügen eintragen, Name: DNS Sync. Neue Versionen erscheinen dort, sobald es auf GitHub ein Release gibt.",
            logNone: "Noch keine Änderungen.", e_add: "Angelegt", e_del: "Entfernt", e_error: "Fehler", e_config: "Einstellung", e_approve: "Freigabe",
            cfg_audit: "Audit-Modus eingeschaltet von ", cfg_live: "Scharf geschaltet von ", cfg_settings: "Einstellungen geändert von ",
            x_net: "Die NAS antwortet nicht.", x_login: "Deine DSM-Anmeldung ist abgelaufen. Bitte melde dich neu an.", x_forbidden: "DNS Sync dürfen nur Administratoren benutzen.",
            x_stopped: "DNS Sync ist im Paket-Zentrum gestoppt.", x_daemon: "Der Dienst antwortet nicht. Starte DNS Sync im Paket-Zentrum neu.", x_nocheck: "Scharf schalten geht erst nach einer erfolgreichen Prüfung.",
            x_map: "Zuordnung nicht gespeichert: ", x_ip: "Bitte eine private IPv4-Adresse eingeben.", x_name: "Dieser Name ist ungültig.", x_dns: "Der DNS-Server antwortet nicht.", x_plan: "Diese Änderung ist nicht mehr aktuell. Bitte noch einmal ansehen.", x_other: "Das hat nicht geklappt: "
        },
        en: {
            t_over: "Overview", t_test: "Self-test", t_set: "Settings", t_log: "Log", t_inst: "Setup",
            audit: "Audit mode", live: "Live",
            auditText: "Only shows what would change. DNS stays untouched.",
            liveText: "Missing records and its own outdated records are corrected automatically.",
            goLive: "Go live …", goAudit: "Back to audit mode",
            goLiveQ: "DNS Sync may then create DNS records for Macs in the domain and change its own records.\n\nImmediately on the next run: {0}. Waiting for approval: {1}.\n\nDomain controllers, the NAS and Windows computers are never touched.",
            goLiveBtn: "Go live", cancel: "Cancel", run: "Check now", busy: "Checking …",
            last: "Last check: {0}", never: "Never checked",
            c_dev: "Device", c_ip: "Address", c_state: "Status", c_act: "DNS records", all: "Show skipped devices, too ({0})",
            none: "No domain-joined Macs found in the DHCP leases.", noresult: "Your Macs appear here after the first check.",
            abort: "The last check was aborted for safety. The self-test shows why.",
            s_ok: "Correct", s_change_a: "Would change", s_change_l: "Changing", s_conflict: "Needs approval", s_done: "Corrected", s_error: "Error", s_skip: "Skipped",
            r_foreign: "There is a record that DNS Sync did not create.", r_newmac: "This Mac uses a MAC address not seen before.",
            r_newvpn: "This Mac connects through this VPN user for the first time.", r_vpnmulti: "This VPN user is connected more than once. It is not clear which device is the Mac.", r_vpngone: "No longer connected via VPN, its own record is removed.",
            r_noname: "Name unknown", r_notdomain: "Not in the domain", r_windows: "Windows registers itself", r_notmac: "Not a Mac",
            r_protected: "Protected: domain controller or NAS", r_ptrprotected: "Protected: reverse record belongs to a server", r_cname: "Name is an alias (CNAME)",
            r_duplicate: "The same Mac is already reachable at {0}", r_changed: "Changed during the check, will retry on the next run",
            r_limit: "Will be handled on the next run", r_ad: "Computer account not readable", r_dns: "DNS not readable", r_write: "Change failed",
            approve: "Approve this change", approved: "Approved, being applied …", approveAudit: "You can approve this after going live.",
            approveQ: "Apply exactly these changes for {0}?", approveN: "Approve selected ({0})", approveNQ: "Apply exactly these changes for {0} Macs?", selAll: "Select all", selOne: "Select {0}", selNew: "Macs with an unknown MAC address or a new VPN login are not included in “all”. Check them individually.", stale: "{0} changes were no longer current and were not approved. Please review them again.", src_bonjour: "Name via Bonjour", src_dhcp: "Name from DHCP", src_map: "Name from mapping", src_cache: "Name remembered",
            foreign: "foreign",
            setupH: "One more step: set up the sync task", offH: "The sync task is not responding", oldH: "The sync task is outdated",
            setupP: "DSM does not allow packages to run as root. Task Scheduler therefore starts the DNS part.",
            offP: "Check in Task Scheduler that the task is enabled, runs as root and has its last run set to 23:55.",
            oldP: "After the update, the root part has to be renewed once. Run via SSH:",
            step1: "Run once via SSH:", step2: "Control Panel → Task Scheduler → Create → Scheduled Task → User-defined script. User: root. Schedule: daily, first run 00:00, every 5 minutes, last run 23:55 (DSM suggests 00:55, which would run the task for only one hour a day). Script:",
            i_state: "Root part: ", i_none: "not set up yet", i_old: "outdated, please repeat step 1", i_off: "set up, not responding right now", i_ok: "set up and current",
            i_insH: "Install", i_step3: "Run the task once. Your Macs then appear in the overview.",
            i_updH: "After an update", i_updP: "If the root part has changed, it says so here and in the overview. Then this command via SSH is enough; the task stays as it is:",
            i_remH: "Remove", i_remP: "In this order:", i_rem1: "Delete the DNS Sync task in Task Scheduler.",
            i_rem2: "Remove the root part via SSH. DNS records are kept:", i_rem2b: "Or together with all records DNS Sync created itself:",
            i_rem3: "Uninstall DNS Sync in Package Center.", i_remN: "Foreign records whose removal you approved are not restored. They are listed in the log.",
            copy: "Copy", copied: "Copied",
            testP: "Checks everything DNS Sync needs without changing anything.",
            k_tool: "samba-tool", k_vpn: "VPN connections", k_conf: "Directory Server", k_leases: "DHCP leases", k_state: "Own storage", k_dns: "DNS zone", k_reverse: "Reverse zone", k_ad: "Computer accounts", k_protect: "Protected addresses", k_server: "DNS server answers consistently", k_bonjour: "Devices answering via Bonjour",
            f_reverse: "None found. Reverse records are left out.", f_bonjour: "None. Are the Macs awake and in the same network?", f_leases: "Empty: ",
            f_server: "The DNS server returns something else than samba-tool: ",
            probeH: "Ask a device for its name", probeP: "Asks via Bonjour, just like the sync does.", lookH: "Look up a DNS record", lookP: "Computer name or IP address. The DNS server of this NAS is asked.",
            ask: "Ask", noanswer: "No answer. The device is asleep, off or does not support Bonjour.", noentry: "No record found.",
            ptr: "Maintain reverse records (PTR)", ptrP: "So the right name shows up for an IP address, e.g. in a print server.",
            vpn: "Include Macs connected via VPN (OpenVPN)", vpnP: "For the VPN Server on this NAS. Connected Macs can then be reached by name. The record is removed again after disconnecting.",
            mapH: "Assign names manually", mapP: "Only needed if a Mac is named differently than its computer account or does not answer the name query over VPN. One line per device: “MAC address = name” or “vpn:user = name”. Use a separate VPN user for each assigned Mac.",
            save: "Save", saved: "Saved",
            updH: "Automatic updates", updP: "Add this address in Package Center under Settings → Package Sources → Add, name: DNS Sync. New versions appear there once there is a release on GitHub.",
            logNone: "No changes yet.", e_add: "Created", e_del: "Removed", e_error: "Error", e_config: "Setting", e_approve: "Approval",
            cfg_audit: "Audit mode turned on by ", cfg_live: "Switched to live by ", cfg_settings: "Settings changed by ",
            x_net: "The NAS did not respond.", x_login: "Your DSM session has expired. Please sign in again.", x_forbidden: "Only administrators may use DNS Sync.",
            x_stopped: "DNS Sync is stopped in Package Center.", x_daemon: "The service is not responding. Restart DNS Sync in Package Center.", x_nocheck: "You can go live after a successful check.",
            x_map: "Mapping not saved: ", x_ip: "Please enter a private IPv4 address.", x_name: "This name is not valid.", x_dns: "The DNS server is not responding.", x_plan: "This change is no longer current. Please review it again.", x_other: "That did not work: "
        }
    };

    var CSS = ".dss{position:absolute;inset:0;display:flex;flex-direction:column;background:#fff;color:#1f2a37;font:13px/1.5 -apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif}" +
        ".dss *{box-sizing:border-box}.dss [hidden]{display:none!important}" +
        ".dss p,.dss h3{margin:0}.dss h3{font-size:14px;font-weight:600;margin-bottom:2px}" +
        ".dss-tabs{display:flex;gap:22px;padding:0 24px;border-bottom:1px solid #dde3ea;flex:none}" +
        ".dss-tab{all:unset;cursor:pointer;padding:11px 0 9px;color:#5a6675;border-bottom:2px solid transparent}" +
        ".dss-tab:hover{color:#1f2a37}.dss-tab[aria-selected=true]{color:#0b5cab;font-weight:600;border-color:#0b5cab}" +
        ".dss-tab:focus-visible,.dss button:focus-visible,.dss input:focus-visible,.dss textarea:focus-visible{outline:2px solid #0b5cab;outline-offset:2px}" +
        ".dss-body{flex:1;overflow:auto;padding:20px 24px 28px}" +
        ".dss-muted{color:#5a6675}.dss-err{background:#fdecea;color:#8f1d14;padding:9px 24px;flex:none;white-space:pre-wrap}" +
        ".dss-mode{display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:18px}.dss-mode>div:first-child{flex:1 1 300px}" +
        ".dss-mode strong{font-size:18px;font-weight:600}.dss-mode.live strong{color:#a33b00}.dss-mode.audit strong{color:#0b5cab}" +
        ".dss-btn{font:inherit;cursor:pointer;height:30px;padding:0 14px;border:1px solid #bcc6d2;border-radius:4px;background:#fff;color:#1f2a37;white-space:nowrap}" +
        ".dss-btn:hover{background:#f1f4f8}.dss-btn:disabled{color:#77828f;background:#f4f6f8;cursor:default}" +
        ".dss-btn.p{background:#0b5cab;border-color:#0b5cab;color:#fff}.dss-btn.p:hover{background:#094c8f}.dss-btn.p:disabled{background:#8fb0d0;border-color:#8fb0d0;color:#fff}" +
        ".dss table{width:100%;border-collapse:collapse}.dss th{text-align:left;font-weight:600;color:#5a6675;padding:6px 14px 6px 0;border-bottom:1px solid #dde3ea}" +
        ".dss td{vertical-align:top;padding:10px 14px 10px 0;border-bottom:1px solid #edf0f4}.dss td b{font-weight:600}" +
        ".dss-num{font-variant-numeric:tabular-nums;white-space:nowrap}" +
        ".dss-st{font-weight:600;white-space:nowrap}.dss-st.ok,.dss-st.done{color:#1b6e3c}.dss-st.change{color:#0b5cab}.dss-st.conflict,.dss-st.warn{color:#8a5300}.dss-st.error,.dss-st.fail{color:#b3261e}.dss-st.skip{color:#5a6675;font-weight:400}" +
        ".dss-act{font:12px/1.6 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}.dss-act .add{color:#1b6e3c}.dss-act .del{color:#b3261e}" +
        ".dss-box{border:1px solid #d9c48f;background:#fdf8ea;border-radius:6px;padding:14px 16px;margin-bottom:20px}.dss-box ol{margin:8px 0 0;padding-left:20px}.dss-box li{margin-top:8px}" +
        ".dss-steps{margin:8px 0;padding-left:20px}.dss-steps li{margin-top:10px}.dss-or{margin-top:10px}.dss-st.warn,.dss-st.ok{white-space:normal}.dss-code{display:flex;gap:8px;margin-top:6px}.dss-code input{flex:1;min-width:0;height:30px;padding:0 8px;font:12px ui-monospace,Menlo,Consolas,monospace;border:1px solid #bcc6d2;border-radius:4px;background:#fff;color:#1f2a37}" +
        ".dss-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:14px}.dss-sec{margin-top:26px;max-width:720px}.dss-sec:first-child{margin-top:0}" +
        ".dss-in{font:inherit;height:30px;padding:0 8px;border:1px solid #bcc6d2;border-radius:4px;width:240px;color:#1f2a37;background:#fff}" +
        ".dss textarea{display:block;width:100%;height:92px;margin-top:8px;padding:8px;font:12px/1.6 ui-monospace,Menlo,Consolas,monospace;border:1px solid #bcc6d2;border-radius:4px;color:#1f2a37;background:#fff;resize:vertical}" +
        ".dss-dlg{position:absolute;inset:0;z-index:20;background:rgba(20,30,45,.35);display:flex;align-items:center;justify-content:center;padding:20px}.dss-dlg>div{background:#fff;border-radius:8px;max-width:480px;padding:20px 22px;box-shadow:0 14px 40px rgba(0,0,0,.3)}.dss-list{max-height:260px;overflow:auto;margin-top:10px;border:1px solid #dde3ea;border-radius:4px;padding:0 12px}.dss-list>div{padding:8px 0;border-bottom:1px solid #edf0f4}.dss-list>div:last-child{border:0}.dss-pick{width:26px}.dss-pickall{display:flex;align-items:center;gap:8px}.dss-bulk{margin:0 0 8px}.dss-dlg p{white-space:pre-line;margin:8px 0 0}.dss-dlg .dss-row{justify-content:flex-end}";

    function el(tag, cls, kids) {
        var e = document.createElement(tag);
        if (cls) { e.className = cls; }
        [].concat(kids === undefined ? [] : kids).forEach(function (k) {
            if (k !== null && k !== undefined) { e.appendChild(typeof k === "object" ? k : document.createTextNode(String(k))); }
        });
        return e;
    }

    /* opt: container, lang, api(op, method, body) → Promise<json>, origin */
    return function (opt) {
        var t = /^(ger|deu|de)/.test(opt.lang) ? L.de : L.en;
        var loc = t === L.de ? "de-DE" : "en-GB";
        var S = null, tab = "over", showAll = false, timer = null, dead = false, sent = {}, sel = {}, dirty = false;

        function T(k, a, b) { return (t[k] || k).replace("{0}", a).replace("{1}", b); }
        function btn(text, fn, primary) {
            var b = el("button", "dss-btn" + (primary ? " p" : ""), text);
            b.type = "button";
            b.addEventListener("click", function () { fn(b); });
            return b;
        }
        function when(s) { return new Date(s * 1000).toLocaleString(loc, { dateStyle: "medium", timeStyle: "short" }); }
        function code(text) {
            var i = el("input");
            i.readOnly = true; i.value = text; i.setAttribute("aria-label", text);
            i.addEventListener("focus", function () { i.select(); });
            return el("div", "dss-code", [i, btn(T("copy"), function (b) {
                i.focus(); i.select();
                var ok = document.execCommand("copy"); // geht auch ohne HTTPS
                if (ok) { b.textContent = T("copied"); setTimeout(function () { b.textContent = T("copy"); }, 1500); }
            })]);
        }

        if (!document.getElementById("dss-css")) {
            var st = el("style", "", CSS);
            st.id = "dss-css";
            document.head.appendChild(st);
        }
        var root = el("div", "dss"), tabs = el("div", "dss-tabs"), err = el("div", "dss-err"), body = el("div", "dss-body");
        tabs.setAttribute("role", "tablist");
        err.setAttribute("role", "alert");
        err.hidden = true;
        var views = {}, tabBtn = {};
        ["over", "test", "set", "log", "inst"].forEach(function (id) {
            var b = tabBtn[id] = el("button", "dss-tab", T("t_" + id));
            b.type = "button";
            b.setAttribute("role", "tab");
            b.addEventListener("click", function () { select(id); });
            tabs.appendChild(b);
            views[id] = el("div");
            body.appendChild(views[id]);
        });
        root.appendChild(tabs); root.appendChild(err); root.appendChild(body);
        opt.container.appendChild(root);

        function select(id) {
            tab = id;
            Object.keys(views).forEach(function (k) {
                views[k].hidden = k !== id;
                tabBtn[k].setAttribute("aria-selected", k === id);
            });
        }
        function showErr(msg) { err.textContent = msg || ""; err.hidden = !msg; }
        function errMsg(j) {
            var e = j && j.error || "net";
            if (e === "map") { return T("x_map") + (j.detail || ""); }
            return t["x_" + e] || T("x_other") + e;
        }
        function call(op, method, data) {
            return opt.api(op, method, data).then(function (j) {
                if (!j || !j.success) { throw j || {}; }
                return j;
            });
        }
        function act(op, data, then) {
            return call(op, "POST", data).then(function (j) { showErr(""); if (then) { then(j); } return refresh(); },
                function (j) { showErr(errMsg(j)); });
        }
        function confirmBox(title, text, ok, fn, extra) {
            var back = document.activeElement;
            function close() { d.remove(); if (back && back.focus) { back.focus(); } }
            var no = btn(T("cancel"), close);
            var d = el("div", "dss-dlg", el("div", "", [el("h3", "", title), el("p", "", text), extra || null,
                el("div", "dss-row", [no, btn(ok, function () { close(); fn(); }, true)])]));
            d.setAttribute("role", "dialog");
            d.setAttribute("aria-modal", "true");
            d.addEventListener("keydown", function (e) { if (e.key === "Escape") { e.stopPropagation(); close(); } });
            root.appendChild(d);
            no.focus();
        }

        // ---- Übersicht ------------------------------------------------------
        var bin = "/usr/local/dnssync/dnssync", setup = "sudo /var/packages/DNSSync/target/bin/dnssync setup";
        function responding() { return S.online || !!(S.last && Date.now() / 1000 - S.last.time < 420); }
        function setupBox() {
            if (!S.everSeen) {
                return el("div", "dss-box", [el("h3", "", T("setupH")), el("p", "", T("setupP")),
                    el("ol", "", [el("li", "", [T("step1"), code(setup)]), el("li", "", [T("step2"), code(bin + " worker")])])]);
            }
            if (S.workerOld) { return el("div", "dss-box", [el("h3", "", T("oldH")), el("p", "", T("oldP")), code(setup)]); }
            if (!responding()) {
                return el("div", "dss-box", [el("h3", "", T("offH")), el("p", "", T("offP")), code(bin + " worker")]);
            }
            return null;
        }
        function actions(r) {
            return el("div", "dss-act", r.actions.map(function (a) {
                var name = a.type === "PTR" ? r.host === "" ? a.node : a.node + " PTR → " + a.value : a.node + " A → " + a.value;
                return el("div", a.op, (a.op === "add" ? "+ " : "− ") + name + (a.foreign ? " (" + T("foreign") + ")" : ""));
            }));
        }
        function reason(r) {
            if (!r.reason) { return null; }
            var s = T("r_" + r.reason, r.detail);
            if (r.status === "error" && r.detail) { s += ": " + r.detail; }
            return el("div", "dss-muted", s);
        }
        function box(on, label, fn, id) {
            var c = el("input");
            c.type = "checkbox"; c.checked = on;
            c.setAttribute("aria-label", label);
            c.setAttribute("data-pick", id);
            c.addEventListener("change", function () { fn(c.checked); });
            return c;
        }
        function approve(rs) {
            var list = el("div", "dss-list", rs.map(function (r) {
                return el("div", "", [el("b", "", r.host + " (" + r.ip + ")"), /^new/.test(r.reason) ? el("div", "dss-st conflict", T("r_" + r.reason)) : null, actions(r)]);
            }));
            var one = rs.length === 1;
            confirmBox(one ? T("approve") : T("approveN", rs.length), one ? T("approveQ", rs[0].host) : T("approveNQ", rs.length),
                one ? T("approve") : T("approveN", rs.length), function () {
                    act("approve", { plans: rs.map(function (r) { return r.plan; }) }, function (j) {
                        rs.forEach(function (r) { sent[r.plan] = 1; });
                        if (j.stale) { sent = {}; stale = T("stale", j.stale); }
                    }).then(function () { if (stale) { showErr(stale); stale = ""; } });
                }, list);
        }
        var stale = "";
        function renderOver() {
            var v = views.over, a = S.config.audit, last = S.last;
            var act0 = document.activeElement, refocus = act0 && v.contains(act0) ? act0.getAttribute("data-pick") : null;
            v.textContent = "";
            v.appendChild(setupBox() || el("span"));
            var count = { change: 0, conflict: 0 }, rows = last ? last.rows : [];
            rows.forEach(function (r) { if (r.status in count) { count[r.status]++; } });
            var run = btn(S.busy ? T("busy") : T("run"), function (b) { b.disabled = true; b.textContent = T("busy"); act("run"); }, true);
            run.disabled = S.busy || !S.online;
            var sw = a ? btn(T("goLive"), function () {
                confirmBox(T("goLiveBtn"), T("goLiveQ", count.change, count.conflict), T("goLiveBtn"), function () { setCfg({ audit: false }); });
            }) : btn(T("goAudit"), function () { setCfg({ audit: true }); });
            sw.disabled = a && (!last || last.aborted);
            v.appendChild(el("div", "dss-mode " + (a ? "audit" : "live"), [
                el("div", "", [el("strong", "", T(a ? "audit" : "live")), el("p", "", T(a ? "auditText" : "liveText")),
                    el("p", "dss-muted", last ? T("last", when(last.time)) : T("never"))]), sw, run]));
            if (!last) { v.appendChild(el("p", "dss-muted", T("noresult"))); return; }
            if (last.aborted) { v.appendChild(el("p", "dss-st error", T("abort"))); return; }
            var vis = rows.filter(function (r) { return showAll || r.status !== "skip" || ["ptrprotected", "cname", "duplicate", "vpnmulti"].indexOf(r.reason) >= 0; });
            // offen = könnte jetzt freigegeben werden; Mehrfachauswahl erst ab zwei Macs
            var open = a ? [] : rows.filter(function (r) { return r.status === "conflict" && S.approved.indexOf(r.plan) < 0 && !sent[r.plan]; });
            var multi = open.length > 1;
            Object.keys(sel).forEach(function (p) { if (!open.some(function (r) { return r.plan === p; })) { delete sel[p]; } });
            if (vis.length) {
                var tb = el("tbody");
                vis.forEach(function (r) {
                    var stl = r.status === "change" ? (last.audit ? "s_change_a" : "s_change_l") : "s_" + r.status;
                    var c3 = [el("span", "dss-st " + r.status, T(stl)), reason(r)];
                    if (r.status === "conflict") {
                        if (S.approved.indexOf(r.plan) >= 0 || sent[r.plan]) { c3.push(el("div", "dss-muted", T("approved"))); }
                        else if (a) { c3.push(el("div", "dss-muted", T("approveAudit"))); }
                        else {
                            var ab = btn(T("approve"), function () { approve([r]); });
                            ab.style.marginTop = "6px";
                            c3.push(ab);
                        }
                    }
                    var pick = null;
                    if (multi) {
                        pick = el("td", "dss-pick");
                        if (open.indexOf(r) >= 0) {
                            pick.appendChild(box(!!sel[r.plan], T("selOne", r.host), function (on) {
                                if (on) { sel[r.plan] = 1; } else { delete sel[r.plan]; }
                                renderOver();
                            }, r.plan));
                        }
                    }
                    tb.appendChild(el("tr", "", [pick,
                        el("td", "", [el("b", "", r.host || r.mac), el("div", "dss-muted", [r.os || r.model, r.source ? T("src_" + r.source) : ""].filter(Boolean).join(" · "))]),
                        el("td", "dss-num", [r.ip, el("div", "dss-muted", r.mac.replace(/^vpn:/, "VPN: "))]), el("td", "", c3), el("td", "", actions(r))]));
                });
                if (multi) {
                    var easy = open.filter(function (r) { return !/^new/.test(r.reason); });
                    var picked = open.filter(function (r) { return sel[r.plan]; });
                    var all = box(easy.length > 0 && easy.every(function (r) { return sel[r.plan]; }), T("selAll"), function (on) {
                        easy.forEach(function (r) { if (on) { sel[r.plan] = 1; } else { delete sel[r.plan]; } });
                        renderOver();
                    }, "all");
                    all.disabled = !easy.length;
                    var go = btn(T("approveN", picked.length), function () { approve(picked); }, true);
                    go.disabled = !picked.length;
                    v.appendChild(el("div", "dss-row dss-bulk", [el("label", "dss-pickall", [all, T("selAll")]), go,
                        easy.length < open.length ? el("span", "dss-muted", T("selNew")) : null]));
                }
                v.appendChild(el("table", "", [el("thead", "", el("tr", "", [multi ? el("th") : null].concat(["c_dev", "c_ip", "c_state", "c_act"].map(function (k) { return el("th", "", T(k)); })))), tb]));
                if (refocus) { var f = v.querySelector('[data-pick="' + refocus + '"]'); if (f) { f.focus(); } }
            } else { v.appendChild(el("p", "dss-muted", T("none"))); }
            var skipped = rows.filter(function (r) { return r.status === "skip"; }).length;
            if (skipped) {
                var cb = el("input");
                cb.type = "checkbox"; cb.checked = showAll;
                cb.addEventListener("change", function () { showAll = cb.checked; renderOver(); });
                v.appendChild(el("label", "dss-row", [cb, T("all", skipped)]));
            }
        }

        // ---- Selbsttest -----------------------------------------------------
        var checks = el("div");
        function tool(h, p, ph, op, key, show) {
            var i = el("input", "dss-in"), out = el("p");
            i.placeholder = ph; i.setAttribute("aria-label", T(h));
            out.style.marginTop = "8px";
            out.setAttribute("aria-live", "polite");
            var b = btn(T("ask"), function () {
                var q = {};
                q[key] = i.value.trim();
                if (!q[key]) { i.focus(); return; }
                b.disabled = true; out.textContent = "…";
                call(op, "POST", q).then(function (j) { out.textContent = show(j); }, function (j) {
                    out.textContent = j.error === "noanswer" ? T("noanswer") : errMsg(j);
                }).then(function () { b.disabled = false; });
            });
            i.addEventListener("keydown", function (e) { if (e.key === "Enter") { b.click(); } });
            return el("div", "dss-sec", [el("h3", "", T(h)), el("p", "dss-muted", T(p)), el("div", "dss-row", [i, b]), out]);
        }
        views.test.appendChild(checks);
        views.test.appendChild(tool("probeH", "probeP", "192.168.0.112", "probe", "ip", function (j) { return j.name + (j.model ? " (" + j.model + ")" : ""); }));
        views.test.appendChild(tool("lookH", "lookP", "mac3", "lookup", "name", function (j) { return j.name + ": " + (j.values.join(", ") || T("noentry")); }));
        function renderTest() {
            checks.textContent = "";
            var run = btn(S.busy ? T("busy") : T("run"), function (b) { b.disabled = true; act("run"); }, true);
            run.disabled = S.busy || !S.online;
            checks.appendChild(el("div", "dss-mode", [el("div", "", [el("p", "", T("testP")), el("p", "dss-muted", S.last ? T("last", when(S.last.time)) : T("never"))]), run]));
            if (!S.last) { return; }
            checks.appendChild(el("table", "", el("tbody", "", S.last.checks.map(function (c) {
                var d = c.detail;
                if (c.state === "warn" && t["f_" + c.id]) { d = T("f_" + c.id) + (c.id === "bonjour" ? "" : d); }
                return el("tr", "", [el("td", "dss-st " + c.state, { ok: "✓", warn: "!", fail: "✕" }[c.state]), el("td", "", T("k_" + c.id)), el("td", "dss-muted", d)]);
            }))));
        }

        // ---- Einstellungen --------------------------------------------------
        var ptr = el("input"), vpn = el("input"), map = el("textarea"), savedMsg = el("span", "dss-muted");
        ptr.type = "checkbox";
        vpn.type = "checkbox";
        map.spellcheck = false;
        map.setAttribute("aria-label", T("mapH"));
        map.placeholder = "02:00:5e:00:00:01 = mac3";
        [ptr, vpn, map].forEach(function (x) { x.addEventListener("input", function () { dirty = true; savedMsg.textContent = ""; }); });
        function setCfg(part) {
            var c = { audit: S.config.audit, ptr: S.config.ptr, vpn: S.config.vpn, map: S.config.map };
            Object.keys(part).forEach(function (k) { c[k] = part[k]; });
            return act("config", c, function () { if ("map" in part) { dirty = false; savedMsg.textContent = T("saved"); } });
        }
        views.set.appendChild(el("div", "dss-sec", [el("label", "dss-row", [ptr, T("ptr")]), el("p", "dss-muted", T("ptrP"))]));
        views.set.appendChild(el("div", "dss-sec", [el("label", "dss-row", [vpn, T("vpn")]), el("p", "dss-muted", T("vpnP"))]));
        views.set.appendChild(el("div", "dss-sec", [el("h3", "", T("mapH")), el("p", "dss-muted", T("mapP")), map,
            el("div", "dss-row", [btn(T("save"), function () {
                var m = {}, bad = "";
                map.value.split("\n").forEach(function (l) {
                    if (!l.trim()) { return; }
                    var p = l.split("=");
                    if (p.length !== 2) { bad = bad || l; return; }
                    m[p[0].trim()] = p[1].trim();
                });
                if (bad) { showErr(T("x_map") + bad); return; }
                setCfg({ ptr: ptr.checked, vpn: vpn.checked, map: m });
            }, true), savedMsg])]));
        views.set.appendChild(el("div", "dss-sec", [el("h3", "", T("updH")), el("p", "dss-muted", T("updP")),
            code("http://127.0.0.1:5000" + opt.sourcePath), code(opt.origin + opt.sourcePath)]));
        function renderSet() {
            if (dirty) { return; }
            ptr.checked = S.config.ptr;
            vpn.checked = S.config.vpn;
            map.value = Object.keys(S.config.map).map(function (k) { return k + " = " + S.config.map[k]; }).join("\n");
        }

        // ---- Einrichtung ----------------------------------------------------
        // Bleibt immer sichtbar: Installation, Update und Rückbau.
        var instState = el("p", "dss-st");
        views.inst.appendChild(el("div", "dss-sec", instState));
        views.inst.appendChild(el("div", "dss-sec", [el("h3", "", T("i_insH")), el("p", "dss-muted", T("setupP")),
            el("ol", "dss-steps", [el("li", "", [T("step1"), code(setup)]), el("li", "", [T("step2"), code(bin + " worker")]), el("li", "", T("i_step3"))])]));
        views.inst.appendChild(el("div", "dss-sec", [el("h3", "", T("i_updH")), el("p", "dss-muted", T("i_updP")), code(setup)]));
        views.inst.appendChild(el("div", "dss-sec", [el("h3", "", T("i_remH")), el("p", "dss-muted", T("i_remP")),
            el("ol", "dss-steps", [el("li", "", T("i_rem1")),
                el("li", "", [T("i_rem2"), code("sudo " + bin + " remove"), el("div", "dss-or", T("i_rem2b")), code("sudo " + bin + " remove --records")]),
                el("li", "", T("i_rem3"))]), el("p", "dss-muted", T("i_remN"))]));
        function renderInst() {
            var s = !S.everSeen ? ["i_none", "warn"] : S.workerOld ? ["i_old", "warn"] : !responding() ? ["i_off", "warn"] : ["i_ok", "ok"];
            instState.textContent = T("i_state") + T(s[0]);
            instState.className = "dss-st " + s[1];
        }

        // ---- Protokoll ------------------------------------------------------
        function renderLog() {
            var v = views.log;
            v.textContent = "";
            if (!S.events.length) { v.appendChild(el("p", "dss-muted", T("logNone"))); return; }
            v.appendChild(el("table", "", el("tbody", "", S.events.slice().reverse().map(function (e) {
                var x = e.text, m = e.kind === "config" && /^(audit|live|settings) (.*)$/.exec(x);
                if (m) { x = T("cfg_" + m[1]) + m[2]; }
                return el("tr", "", [el("td", "dss-num dss-muted", when(e.time)), el("td", "dss-st " + ({ add: "ok", del: "conflict", error: "error" }[e.kind] || "skip"), T("e_" + e.kind)), el("td", "", x)]);
            }))));
        }

        var lastJSON = "";
        function refresh() {
            clearTimeout(timer);
            return call("status", "GET").then(function (j) {
                if (dead) { return; }
                S = j;
                sent = {}; // ab hier weiß es der Dienst
                // nur neu zeichnen, wenn sich etwas geändert hat (Fokus bleibt erhalten)
                var s = JSON.stringify([j, Math.floor(Date.now() / 60000)]);
                if (s !== lastJSON && !root.querySelector(".dss-dlg")) {
                    lastJSON = s;
                    renderOver(); renderTest(); renderSet(); renderLog(); renderInst();
                }
                if (netErr) { netErr = false; showErr(""); }
            }, function (j) { netErr = true; showErr(errMsg(j)); }).then(function () {
                if (!dead) { timer = setTimeout(refresh, S && S.busy ? 1500 : 5000); }
            });
        }
        var netErr = false;
        select(tab);
        refresh();
        return { destroy: function () { dead = true; clearTimeout(timer); root.remove(); }, select: select };
    };
})();
