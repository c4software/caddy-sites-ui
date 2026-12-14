// TCP/UDP ports relayed by Caddy (module caddy-l4): rows of the site list,
// and the editor's « Port TCP/UDP » kind. Saved by the server in its
// settings and written to layer4.caddy (not one file each, as sites are).

import { api, apiAll } from '../lib/api.js';
import { navigate } from './core.js';

/** Several changes at once (stream, return to the page): one read */
let loadTimer = 0;

export const ports = () => ({
  /** Each server's ports ('' for the server shown, its name with all servers):
   *  { entries, file, imported, crowdsec, published: { known, error, container, ports } } */
  ptBy: {},

  /** The server shown: its ports' state, null until read (and with all servers) */
  get pt() { return this.allMode ? null : this.ptBy[''] || null; },

  async loadPorts() {
    try {
      if (this.allMode) {
        // A server that does not answer keeps the ports last read
        const by = { ...this.ptBy };
        delete by[''];
        for (const r of await apiAll('/api/ports', this.serverNames())) if (r.ok) by[r.server] = r.data;
        this.ptBy = by;
      } else {
        this.ptBy = { '': await api('GET', '/api/ports') };
      }
      // Their connections are counted per port
      this.knowHosts();
    } catch (e) {
      this.toast('Ports relayés illisibles', e);
    }
  },
  loadPortsSoon() {
    clearTimeout(loadTimer);
    loadTimer = setTimeout(() => this.loadPorts(), 300);
  },

  /** Old address of the ports page: the site list, showing its ports */
  portsEnter() {
    this.kind = 'port';
    return navigate('/sites');
  },

  /** One row of the site list per port, shaped as a site where it can be */
  get portRows() {
    const names = this.allMode ? this.serverNames() : [''];
    return names.flatMap((n) => ((this.ptBy[n] && this.ptBy[n].entries) || []).map((p) => ({
      port: p,
      server: n,
      name: p.name,
      key: (n ? n + '/' : '') + 'port:' + p.name,
      enabled: !p.disabled,
      hosts: [],
      /** Key of its connections in the statistics (tcp/2222, udp/53) */
      logHost: this.portHost(p),
      description: p.description || '',
      features: { upstreams: [p.target] },
      spec: null,
    })));
  },

  /** A port chosen elsewhere (palette): its form, or the list showing it */
  openPortRow(s) {
    if (!this.noWrite && !s.server) return this.openEditor(s);
    this.kind = 'port';
    this.search = s.name;
    navigate('/sites');
  },

  portProto(p) { return p.udp ? 'UDP' : 'TCP'; },
  portLabel(p) { return `${this.portProto(p)} ${p.port}`; },
  portHost(p) { return `${p.udp ? 'udp' : 'tcp'}/${p.port}`; },
  /** The port of a connection's host (tcp/2222), on the server shown or the event's */
  portOfHost(h, server) {
    const st = this.ptBy[this.allMode ? server || '' : ''];
    return ((st && st.entries) || []).find((p) => this.portHost(p) === h) || null;
  },
  ptOf(s) { return this.ptBy[(s && s.server) || ''] || null; },
  /** Published by Caddy's container: true, false, or null when Docker does not say */
  portPublished(s) {
    const st = this.ptOf(s);
    const pub = st && st.published;
    if (!pub || !pub.known) return null;
    return pub.ports.some((x) => x[0] === s.port.port && x[1] === s.port.udp);
  },
  composeLine(p) { return `- "${p.port}:${p.port}${p.udp ? '/udp' : ''}"`; },
  /** Ports of the server shown that Docker does not publish yet */
  unpublished() { return this.portRows.filter((s) => s.enabled && !s.server && this.portPublished(s) === false).map((s) => s.port); },
  /** Ports not set up on the server shown, when the list shows them or some are saved */
  portsSetupNeeded() { return !!(this.pt && !this.pt.imported && (this.kind === 'port' || this.pt.entries.length)); },

  async togglePort(s, box) {
    if (this.noWrite) return this.needServer();
    if (box) box.disabled = true;
    const p = s.port;
    try {
      await api('PUT', '/api/ports/' + encodeURIComponent(p.name), { ...p, disabled: !p.disabled });
      this.toast(`${p.name} ${p.disabled ? 'activé' : 'désactivé'} · Caddy rechargé`);
    } catch (e) {
      if (box) box.checked = s.enabled;
      this.toast(e.message, e);
    } finally {
      if (box) box.disabled = false;
    }
    if (this.conn !== 'on') await this.loadPorts();
  },

  askDeletePort(s) {
    if (this.noWrite) return this.needServer();
    const p = s.port;
    this.confirm = {
      title: `Supprimer ${p.name} ?`,
      server: this.onServer,
      text: `Caddy cessera d’écouter sur le port ${p.port}/${this.portProto(p)}. Pensez aussi à retirer sa publication dans Docker.`,
      ok: 'Supprimer',
      action: async () => {
        await api('DELETE', '/api/ports/' + encodeURIComponent(p.name));
        this.toast(`${p.name} supprimé · Caddy rechargé`);
        if (this.conn !== 'on') await this.loadPorts();
      },
    };
  },

  askPortsSetup() {
    if (this.noWrite) return this.needServer();
    const file = this.pt.file;
    this.confirm = {
      title: 'Activer les ports relayés ?',
      server: this.onServer,
      text: `Modifications : créer ${file} et ajouter « import ${file} » aux options globales du Caddyfile. Le tout est vérifié par Caddy avant d’être appliqué, et visible dans l’historique.`,
      ok: 'Activer',
      action: async () => {
        await api('POST', '/api/ports/setup');
        this.toast('Ports relayés activés · Caddy rechargé');
        await this.loadPorts();
      },
    };
  },
});
