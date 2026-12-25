// SPDX-License-Identifier: AGPL-3.0-only
/* DNS Sync – DSM-Fenster und Anmeldung bei der NAS. */
Ext.ns("SYNO.SDS.DNSSync");

(function () {
    var BASE = "/webman/3rdparty/DNSSync/";

    Ext.define("SYNO.SDS.DNSSync.Instance", {
        extend: "SYNO.SDS.AppInstance",
        appWindowName: "SYNO.SDS.DNSSync.Window",
        constructor: function () { this.callParent(arguments); }
    });

    Ext.define("SYNO.SDS.DNSSync.Window", {
        extend: "SYNO.SDS.AppWindow",

        constructor: function (config) {
            var me = this;
            me.token = null;
            me.tokenExp = 0;
            config = Ext.apply({
                title: "DNS Sync",
                width: 940, height: 620, minWidth: 620, minHeight: 400,
                layout: "fit",
                html: "",
                listeners: {
                    afterrender: function () { me.setup(); },
                    destroy: function () { if (me.panel) { me.panel.destroy(); me.panel = null; } }
                }
            }, config);
            me.callParent([config]);
        },

        setup: function () {
            var me = this;
            me.body.dom.style.position = "relative";
            me.panel = new DNSSyncPanel({
                container: me.body.dom,
                lang: (window._S && _S("lang")) || "enu",
                origin: window.location.origin,
                sourcePath: BASE + "api.cgi?a=source",
                api: function (op, method, body) { return me.api(op, method, body, false); }
            });
        },

        getToken: function () {
            var me = this;
            if (me.token && Date.now() < me.tokenExp) { return Promise.resolve(me.token); }
            var syno = (window._S && _S("SynoToken")) || "";
            return fetch(BASE + "api.cgi?a=token&SynoToken=" + encodeURIComponent(syno), {
                method: "GET", credentials: "same-origin", cache: "no-store", headers: { "X-SYNO-TOKEN": syno }
            }).then(function (r) { return r.json(); }).then(function (j) {
                if (!j.success) { throw j; }
                me.token = j.token;
                me.tokenExp = Date.now() + (j.ttl - 300) * 1000;
                return j.token;
            });
        },

        api: function (op, method, body, again) {
            var me = this;
            return me.getToken().then(function (tok) {
                return fetch(BASE + "api.cgi?a=api&op=" + op + "&t=" + encodeURIComponent(tok), {
                    method: method, credentials: "same-origin", cache: "no-store",
                    headers: body ? { "Content-Type": "application/json" } : {},
                    body: body ? JSON.stringify(body) : undefined
                }).then(function (r) { return r.json(); });
            }).then(function (j) {
                if (j.error === "token" && !again) { me.token = null; return me.api(op, method, body, true); }
                return j;
            }, function (e) { return e && e.error ? e : { success: false, error: "net" }; });
        }
    });
})();
