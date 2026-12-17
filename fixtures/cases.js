export const cases = [
  {
    id: "legit-internal",
    label: "legit",
    message: { from: "Ada Lovelace <ada@acme.org>" },
    options: { ownDomain: "acme.org" }
  },
  {
    id: "legit-subdomain",
    label: "legit",
    message: { from: "Billing <billing@mail.acme.org>" },
    options: { ownDomain: "acme.org" }
  },
  {
    id: "legit-newsletter",
    label: "legit",
    message: { from: "The Practical Security Weekly <news@securityweekly.example>" },
    options: {}
  },
  {
    id: "legit-paypal-official",
    label: "legit",
    message: { from: "PayPal <service@paypal.com>" },
    options: {}
  },
  {
    id: "legit-vip-on-domain",
    label: "legit",
    message: { from: "Ada Lovelace <ada@acme.org>" },
    options: { ownDomain: "acme.org", vips: [{ name: "Ada Lovelace", domain: "acme.org" }] }
  },
  {
    id: "legit-reply-to-same",
    label: "legit",
    message: { from: "Acme News <news@acme.org>", replyTo: "support@acme.org" },
    options: { ownDomain: "acme.org" }
  },
  {
    id: "legit-freelancer",
    label: "legit",
    message: { from: "Joel Okon <joel.okon@gmail.com>" },
    options: {}
  },
  {
    id: "legit-trusted-vendor",
    label: "legit",
    message: { from: "Mary Johnson <billing@marysdesigns.org>" },
    options: { ownDomain: "acme.org", trustedDomains: ["marysdesigns.org"] }
  },
  {
    id: "legit-accented",
    label: "legit",
    message: { from: "Café Lumière <hello@cafelumiere.africa>" },
    options: {}
  },
  {
    id: "spoof-homoglyph-paypal",
    label: "spoof",
    message: { from: "PayPal <service@paypa1.com>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-cyrillic-microsoft",
    label: "spoof",
    message: { from: "Microsoft 365 <admin@xn--mcrosoft-thh.com>" },
    options: {},
    expectSignals: ["identity.mixed_script_domain", "identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-punycode-paypal",
    label: "spoof",
    message: { from: "PayPal <security@xn--l-7sba6dbr.com>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-display-brand",
    label: "spoof",
    message: { from: "PayPal Security <alerts@paypal-verify-account.top>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-vip-ceo",
    label: "spoof",
    message: { from: "Ada Lovelace <ada.lovelace@acme-payments.com>" },
    options: { ownDomain: "acme.org", vips: [{ name: "Ada Lovelace", domain: "acme.org" }] },
    expectSignals: ["identity.vip_impersonation", "identity.lookalike_domain"]
  },
  {
    id: "spoof-role-finance",
    label: "spoof",
    message: { from: "Finance Department <billing@random-mail.xyz>" },
    options: { ownDomain: "acme.org" },
    expectSignals: ["identity.role_impersonation"]
  },
  {
    id: "spoof-reply-to-mismatch",
    label: "spoof",
    message: { from: "Acme Billing <help@acme-billing.com>", replyTo: "collect@evil-payments.top" },
    options: { ownDomain: "acme.org" },
    expectSignals: ["identity.reply_to_mismatch"]
  },
  {
    id: "spoof-subdomain-brand",
    label: "spoof",
    message: { from: "PayPal <service@paypal.com.secure-login.top>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-hyphen-brand",
    label: "spoof",
    message: { from: "Microsoft <admin@microsoft-login.com>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-tld-swap",
    label: "spoof",
    message: { from: "PayPal <service@paypal.co>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-typo-domain",
    label: "spoof",
    message: { from: "Google <security@gooogle.com>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-hidden-unicode",
    label: "spoof",
    message: { from: "Pay\u200Bpal <service@paypal-verify.top>" },
    options: {},
    expectSignals: ["identity.hidden_unicode", "identity.lookalike_domain", "identity.display_name_spoof"]
  },
  {
    id: "spoof-nigerian-bank",
    label: "spoof",
    message: { from: "GTBank Alert <security@gtbank-verify.com>" },
    options: {},
    expectSignals: ["identity.lookalike_domain", "identity.display_name_spoof"]
  }
];
