// Reusable form field definitions for generic tools. `kind` selects the validation rule in src/core/field-validation.js.
import { USER_AGENT_OPTIONS } from '../core/user-agents.js';

export const F = {
  url: (o = {}) => ({ name: 'url', label: 'URL', type: 'url', kind: 'url', placeholder: 'https://example.com', required: true, ...o }),
  urlOrDomain: (o = {}) => ({ name: 'url', label: 'Website URL or domain', type: 'text', kind: 'urlOrDomain', placeholder: 'example.com', required: true, hint: 'A domain name is checked over HTTPS.', ...o }),
  domain: (o = {}) => ({ name: 'domain', label: 'Domain name', type: 'text', kind: 'domain', placeholder: 'example.com', required: true, ...o }),
  hostname: (o = {}) => ({ name: 'host', label: 'Hostname', type: 'text', kind: 'hostname', placeholder: 'example.com', required: true, ...o }),
  ip: (o = {}) => ({ name: 'ip', label: 'IP address', type: 'text', kind: 'ip', placeholder: '8.8.8.8 or 2001:4860:4860::8888', required: true, ...o }),
  userAgent: (o = {}) => ({ name: 'ua', label: 'User agent', type: 'select', options: USER_AGENT_OPTIONS, default: 'browser', ...o }),
  select: (name, label, options, def, o = {}) => ({ name, label, type: 'select', options, default: def, ...o }),
  number: (name, label, o = {}) => ({ name, label, type: 'number', ...o }),
  text: (name, label, o = {}) => ({ name, label, type: 'text', ...o }),
  textarea: (name, label, o = {}) => ({ name, label, type: 'textarea', rows: 8, ...o }),
  checkbox: (name, label, o = {}) => ({ name, label, type: 'checkbox', ...o }),
  /** Required acknowledgement for the few tools that connect to a host or probe well-known paths. */
  authorized: () => ({ name: 'confirm', label: 'I own this host or am authorized to test it', type: 'checkbox', required: true, hint: 'Required. This tool connects to or probes the target, so use it only on systems you are allowed to test.' }),
};
