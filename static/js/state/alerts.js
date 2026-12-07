// Alerts section of the settings page: thresholds, channels, last alerts sent.

import { api } from '../lib/api.js';

export const ALERT_KINDS = {
  down: 'Cible injoignable',
  up: 'Cible rétablie',
  errors: 'Erreurs serveur',
  refused: 'Requêtes refusées',
  cert: 'Certificat',
  test: 'Test',
};

export const alerts = () => ({
  ALERT_KINDS,
  /** { channels, settings, recent } from the server; al: settings being edited */
  alertsInfo: null,
  al: null,
  alBusy: false,

  async loadAlerts(keepForm = false) {
    try {
      this.alertsInfo = await api('GET', '/api/alerts');
      // The form keeps what is being typed
      if (!keepForm || !this.al) this.al = { ...this.alertsInfo.settings };
    } catch (e) {
      this.toast('Alertes illisibles', e);
    }
  },

  get alertsChanged() {
    return this.al && this.alertsInfo && JSON.stringify(this.al) !== JSON.stringify(this.alertsInfo.settings);
  },

  async saveAlerts() {
    this.alBusy = true;
    try {
      const body = { ...this.al, down_minutes: +this.al.down_minutes || 0, errors_5min: +this.al.errors_5min || 0, refused_5min: +this.al.refused_5min || 0 };
      await api('PUT', '/api/alerts', body);
      this.toast('Alertes enregistrées');
      await this.loadAlerts();
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      this.alBusy = false;
    }
  },

  async testAlert() {
    this.alBusy = true;
    try {
      await api('POST', '/api/alerts/test');
      this.toast('Message de test envoyé');
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      this.alBusy = false;
      this.loadAlerts(true);
    }
  },
});
