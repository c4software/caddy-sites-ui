// TCP/UDP ports relayed by Caddy (module caddy-l4): the /ports page and its dialog.

import { api } from '../lib/api.js';
import { navigate } from './core.js';

const EMPTY = { name: '', port: '', udp: false, target: '', crowdsec: false, allow: '', disabled: false, description: '' };

export const ports = () => ({
  /** Server state: { entries, file, imported, crowdsec, published: { known, error, container, ports } } */
  pt: null,
  /** Dialog: { old, form, busy, error } */
  ptEd: null,

  async loadPorts() {
    if (this.allMode) return;
    try {
      this.pt = await api('GET', '/api/ports');
    } catch (e) {
      this.toast('Ports relayés illisibles', e);
    }
  },

  async portsEnter() {
    // Ports are a server's: all servers, the dashboard
    if (this.allMode) return navigate('/');
    this.ptEd = null;
    try {
      await this.ready;
    } catch {
      return; // server unreachable: already shown
    }
    this.loadPorts();
    this.loadContainers();
  },

  portProto(p) { return p.udp ? 'UDP' : 'TCP'; },
  portFilters(p) {
    const f = [];
    if (p.crowdsec) f.push('CrowdSec');
    if (p.allow.length) f.push(p.allow.join(', '));
    return f.length ? f.join(' · ') : 'tout Internet';
  },
  /** Published by Caddy's container: true, false, or null when Docker does not say */
  portPublished(p) {
    const pub = this.pt && this.pt.published;
    if (!pub || !pub.known) return null;
    return pub.ports.some((x) => x[0] === p.port && x[1] === p.udp);
  },
  /** The line for the port being typed in the dialog */
  composeDraft() { const f = this.ptEd && this.ptEd.form; return f ? this.composeLine({ port: f.port, udp: f.udp }) : ''; },
  composeLine(p) { return `- "${p.port}:${p.port}${p.udp ? '/udp' : ''}"`; },
  /** Entries Docker does not publish yet */
  unpublished() { return ((this.pt && this.pt.entries) || []).filter((p) => !p.disabled && this.portPublished(p) === false); },
  publishedNote() {
    const pub = this.pt && this.pt.published;
    if (!pub) return '';
    return pub.known ? `Conteneur de Caddy : ${pub.container}` : `Publication des ports non vérifiée : ${pub.error}`;
  },

  /** Container suggestions for the target: name:port of each port it listens on */
  portTargets() {
    const d = this.dockers;
    if (!d || !d.available) return [];
    const out = [];
    for (const c of d.containers) for (const p of c.ports) out.push(`${c.name}:${p}`);
    return out;
  },

  newPort() {
    if (this.noWrite) return this.needServer();
    this.ptEd = { old: null, form: { ...EMPTY, crowdsec: !!(this.pt && this.pt.crowdsec) }, busy: false, error: '' };
  },
  editPort(p) {
    if (this.noWrite) return this.needServer();
    this.ptEd = { old: p.name, form: { ...EMPTY, ...p, port: String(p.port), allow: p.allow.join(' ') }, busy: false, error: '' };
  },
  closePort() { if (!(this.ptEd && this.ptEd.busy)) this.ptEd = null; },

  async savePort() {
    const e = this.ptEd;
    const f = e.form;
    const body = {
      name: f.name.trim(),
      port: Number(f.port),
      udp: !!f.udp,
      target: f.target.trim(),
      crowdsec: !!f.crowdsec,
      allow: f.allow.split(/[\s,]+/).filter(Boolean),
      disabled: !!f.disabled,
      description: f.description.trim(),
    };
    if (!Number.isInteger(body.port) || body.port < 1 || body.port > 65535) {
      e.error = 'Port d’écoute invalide (1 à 65535)';
      return;
    }
    e.busy = true;
    e.error = '';
    try {
      if (e.old) await api('PUT', '/api/ports/' + encodeURIComponent(e.old), body);
      else await api('POST', '/api/ports', body);
      this.toast(`${body.name} : port ${body.port} enregistré · Caddy rechargé`);
      if (this.ptEd === e) this.ptEd = null;
      if (this.conn !== 'on') await this.loadPorts();
    } catch (err) {
      e.error = err.message;
      e.busy = false;
    }
  },

  askDeletePort(p) {
    if (this.noWrite) return this.needServer();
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

  async togglePort(p) {
    if (this.noWrite) return this.needServer();
    try {
      await api('PUT', '/api/ports/' + encodeURIComponent(p.name), { ...p, disabled: !p.disabled });
      this.toast(`${p.name} ${p.disabled ? 'activé' : 'désactivé'} · Caddy rechargé`);
      if (this.conn !== 'on') await this.loadPorts();
    } catch (e) {
      this.toast(e.message, e);
    }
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
        if (this.conn !== 'on') await this.loadPorts();
      },
    };
  },
});
