// A plugin written for a plugin API version this Chaperone doesn't support.
module.exports = {
  apiVersion: 2,
  id: 'CHAP-FUTURE-001',
  title: 'From the future',
  severity: 'low',
  category: 'supply-chain',
  owasp: 'LLM05: Supply Chain',
  detects: 'Nothing.',
  heuristic: 'None.',
  remediation: 'None.',
  run() {
    return [];
  },
};
