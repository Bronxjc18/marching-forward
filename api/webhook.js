// Marching Forward — Stripe webhook relay (Vercel serverless function).
//
// Lives at api/webhook.js in the Bronxjc18/marching-forward repo (deployed
// by importing that repo into Vercel). Stripe sends checkout.session.
// completed here the second a gift lands. The function verifies the Stripe
// signature, adds the donor to donors.json via the GitHub API, and sends
// two emails via Resend: a notice to the office and a thank-you to the
// donor. No polling, no Apps Script (Stripe cannot deliver webhooks to
// Apps Script: its /exec URL answers 302 and Stripe does not follow
// redirects), and no Cloudflare (Cloudflare's sign-up bot check and its
// sign-in verification both reject the cloud browser — account created
// 2026-11-29 on Saadia's phone, but the dashboard is unreachable from
// here; relay moved to Vercel 2026-11-29 with Saadia's approval).
//
// Vercel env vars (Project Settings > Environment Variables):
//   STRIPE_WEBHOOK_SECRET — signing secret from the Stripe webhook endpoint
//   GITHUB_TOKEN           — fine-grained PAT, Contents read+write on the repo
//   RESEND_API_KEY         — Resend key, sending access, restricted to
//                            bronxjewishcenter.org (starts with re_)
// The donor thank-you carries the shul's letterhead as its header — Saadia
// confirmed 2026-11-29 to use the same letterhead (the Pelham Parkway one
// on file: "Bronx Jewish Center at Pelham Parkway"). The gift itself is to
// Bronx Jewish Center (Tax ID 46-2347080), so the body and sign-off stay
// Bronx Jewish Center; only the header is the letterhead.
//
// Checkout custom fields (all optional, on every payment link): Name,
// Donate anonymously (dropdown), Message or dedication. Stripe allows
// only 3 custom fields, and its built-in billing address collection
// turned out to be required, not optional (tested 2026-11-29), so no
// address is collected on the links right now. The code still reads an
// address if one ever arrives — first a custom 'Address' field, then
// the built-in billing address — so it works either way. Any address
// goes ONLY to the office notice email — never into donors.json,
// because the page's donor list is public.

const crypto = require('node:crypto');

const GITHUB_REPO = 'Bronxjc18/marching-forward';
const GITHUB_PATH = 'donors.json';
const GITHUB_API = 'https://api.github.com/repos/' + GITHUB_REPO + '/contents/' + GITHUB_PATH;

const OFFICE_EMAIL = 'office@bronxjewishcenter.org';
const FROM_EMAIL = 'Bronx Jewish Center <office@bronxjewishcenter.org>';
const TAX_ID = '46-2347080'; // Bronx Jewish Center

const LEVELS = { 36: 'Friend', 180: 'Supporter', 720: 'Partner', 1800: 'Benefactor', 3600: 'Founder' };

// Vercel must not parse the body: Stripe's signature is over the raw bytes.
// NOTE: the handler must be assigned to module.exports BEFORE .config is
// set on it — assigning module.exports afterwards would wipe the config out.
module.exports = async (req, res) => {
  if (req.method === 'GET') {
    return res.status(200).send('Marching Forward relay is running.');
  }
  if (req.method !== 'POST') {
    return res.status(405).send('Method not allowed');
  }
  try {
    const rawBody = await readRawBody(req);
    const sigHeader = req.headers['stripe-signature'] || '';
    if (!verifyStripeSignature(rawBody, sigHeader, process.env.STRIPE_WEBHOOK_SECRET)) {
      return res.status(403).json({ error: 'bad signature' });
    }
    const event = JSON.parse(rawBody);
    if (event.type !== 'checkout.session.completed') {
      return res.status(200).json({ received: true, ignored: event.type });
    }
    const session = event.data.object;
    const donor = donorFromSession(session);
    const added = await addDonor(donor, session.id, process.env.GITHUB_TOKEN);
    if (!added) {
      // Already recorded (e.g. a Stripe retry) — do not email twice.
      return res.status(200).json({ received: true, added: false, donor: donor.name });
    }
    await sendEmails(donor, session, process.env.RESEND_API_KEY);
    return res.status(200).json({ received: true, added: true, donor: donor.name });
  } catch (err) {
    // Return 500 so Stripe retries the delivery.
    return res.status(500).json({ error: String(err && err.message ? err.message : err) });
  }
};

module.exports.config = { api: { bodyParser: false } };

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

// ---- Stripe signature check (t=<ts>,v1=<hmac>[,v1=<hmac>]) ----
function verifyStripeSignature(payload, sigHeader, secret) {
  if (!secret || !sigHeader) return false;
  const parts = {};
  sigHeader.split(',').forEach((kv) => {
    const i = kv.indexOf('=');
    if (i > 0) {
      (parts[kv.slice(0, i)] = parts[kv.slice(0, i)] || []).push(kv.slice(i + 1));
    }
  });
  const ts = Number((parts.t || [])[0]);
  if (!ts || Math.abs(Date.now() / 1000 - ts) > 300) return false;
  const expected = crypto.createHmac('sha256', secret).update(ts + '.' + payload).digest('hex');
  const expectedBuf = Buffer.from(expected, 'hex');
  for (const v1 of parts.v1 || []) {
    try {
      const sigBuf = Buffer.from(v1, 'hex');
      if (sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf)) {
        return true;
      }
    } catch (e) { /* malformed v1 value — try the next one */ }
  }
  return false;
}

// ---- Build one donor record from a Checkout Session ----
// Mirrors donorFromSession in ../stripe-webhook/Code.gs and
// ../stripe-poll/poll_stripe.py — same record shape the page reads.
function donorFromSession(session) {
  const fields = {};
  (session.custom_fields || []).forEach((f) => {
    const label = (f.label && f.label.custom) || f.key || '';
    let value = '';
    if (f.type === 'text' && f.text) value = f.text.value || '';
    if (f.type === 'dropdown' && f.dropdown) value = f.dropdown.value || '';
    if (f.type === 'numeric' && f.numeric) value = f.numeric.value || '';
    fields[label] = value;
  });
  const anonymous = (fields['Donate anonymously'] || '').indexOf('Yes') === 0;
  // Field was renamed "Display name" -> "Name" 2026-11-29 (Saadia); keep
  // the old label as a fallback for sessions created before the rename.
  const displayName = (fields['Name'] || fields['Display name'] || '').trim();
  const name = anonymous ? 'Anonymous'
    : (displayName || (session.customer_details && session.customer_details.name) || 'Anonymous');
  return {
    name,
    amount: Math.round((session.amount_total || 0)) / 100,
    at: new Date((session.created || Date.now() / 1000) * 1000).toISOString(),
    anonymous,
    message: (fields['Message or dedication'] || '').trim(),
    // Donor's mailing address. Prefer the old custom field if present,
    // otherwise Stripe's built-in billing address (customer_details.
    // address: line1, line2, city, state, postal_code, country). Kept OUT
    // of donors.json — the page's donor list is public. It goes only to
    // the office notice email; addDonor strips it before writing.
    address: (fields['Address'] || formatAddress(session.customer_details && session.customer_details.address) || '').trim(),
    session: session.id,
  };
}

// One-line mailing address from Stripe's structured billing address.
function formatAddress(a) {
  if (!a) return '';
  return [a.line1, a.line2, a.city, a.state, a.postal_code, a.country]
    .filter((p) => p && String(p).trim())
    .join(', ');
}

// ---- Read donors.json, add the donor (dedupe by session id), write back ----
async function addDonor(donor, sessionId, token) {
  const headers = {
    Authorization: 'Bearer ' + token,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'marching-forward-relay/1.0',
  };
  const getResp = await fetch(GITHUB_API, { method: 'GET', headers });
  if (getResp.status !== 200) throw new Error('GitHub read failed: ' + getResp.status);
  const file = await getResp.json();
  const data = JSON.parse(Buffer.from(file.content.replace(/\n/g, ''), 'base64').toString('utf8'));
  if (!Array.isArray(data.donors)) data.donors = [];
  if (typeof data.raised !== 'number') data.raised = 0;
  if (data.donors.some((d) => d.session === sessionId)) return false;
  // Strip the address: donors.json is public, the address is not for the page.
  const { address, ...publicDonor } = donor;
  data.donors.unshift(publicDonor);
  data.raised = Math.round((data.raised + donor.amount) * 100) / 100;
  const putResp = await fetch(GITHUB_API, {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: 'Add donor ' + donor.name + ' $' + donor.amount + ' via Stripe webhook',
      content: Buffer.from(JSON.stringify(data, null, 2), 'utf8').toString('base64'),
      sha: file.sha,
    }),
  });
  if (putResp.status !== 200 && putResp.status !== 201) {
    throw new Error('GitHub write failed: ' + putResp.status + ' ' + (await putResp.text()));
  }
  return true;
}

// ---- The two emails, via Resend ----
async function sendEmails(donor, session, apiKey) {
  const level = LEVELS[donor.amount] || 'Custom amount';
  const amountStr = fmtUSD(donor.amount);
  const when = new Date(donor.at).toLocaleString('en-US', {
    timeZone: 'America/New_York', month: 'long', day: 'numeric', year: 'numeric',
    hour: 'numeric', minute: '2-digit',
  });
  const donorEmail = session.customer_details && session.customer_details.email;

  // 1. Notice to the office.
  await sendResend(apiKey, 'office-' + donor.session, {
    from: FROM_EMAIL,
    to: [OFFICE_EMAIL],
    reply_to: OFFICE_EMAIL,
    subject: 'New Marching Forward gift: ' + donor.name + ' — ' + amountStr,
    text:
      'New Marching Forward gift: ' + donor.name + ' gave ' + amountStr + ' (' + level + ') on ' + when + '.\n' +
      'Their message: "' + (donor.message || '') + '".\n' +
      'Donor email: ' + (donorEmail || 'not provided') + '.\n' +
      'Donor address: ' + (donor.address || 'not provided') + '.\n' +
      'Anonymous on the page: ' + (donor.anonymous ? 'yes' : 'no') + '.\n' +
      'Stripe session: ' + donor.session,
  });

  // 2. Thank-you to the donor (only if Stripe collected an email).
  if (donorEmail) {
    const greetingName = donor.anonymous ? 'Friend' : donor.name;
    await sendResend(apiKey, 'donor-' + donor.session, {
      from: FROM_EMAIL,
      to: [donorEmail],
      reply_to: OFFICE_EMAIL,
      subject: 'Thank you for your gift to Bronx Jewish Center',
      text: thankYouText(greetingName, amountStr, when),
      html: thankYouHtml(greetingName, amountStr, when),
    });
  }
}

async function sendResend(apiKey, idemKey, payload) {
  const resp = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: 'Bearer ' + apiKey,
      'Content-Type': 'application/json',
      'Idempotency-Key': idemKey,
      'User-Agent': 'marching-forward-relay/1.0',
    },
    body: JSON.stringify(payload),
  });
  if (resp.status !== 200 && resp.status !== 201) {
    throw new Error('Resend send failed: ' + resp.status + ' ' + (await resp.text()));
  }
}

function fmtUSD(amount) {
  return amount.toLocaleString('en-US', { style: 'currency', currency: 'USD' });
}

function thankYouText(name, amountStr, when) {
  return (
    'Bronx Jewish Center at Pelham Parkway\n' +
    '900 Pelham Parkway South, Bronx, New York 10462\n' +
    '(718) 812-1701 • office@bronxjewishcenter.org • www.bronxjewishcenter.org\n\n' +
    'Dear ' + name + ',\n\n' +
    'Thank you for your generous gift of ' + amountStr + ' to Bronx Jewish Center’s Marching Forward campaign, received on ' + when + '.\n\n' +
    'Bronx Jewish Center, Tax ID ' + TAX_ID + '. No goods or services were provided in exchange for your gift.\n\n' +
    'With gratitude,\nBronx Jewish Center'
  );
}

function thankYouHtml(name, amountStr, when) {
  return (
    '<div style="font-family: Georgia, serif; color: #222; max-width: 600px;">' +
    '<div style="text-align: center; border-bottom: 2px solid #8a6d3b; padding-bottom: 12px; margin-bottom: 24px;">' +
    '<div style="font-size: 22px; font-weight: bold;">Bronx Jewish Center at Pelham Parkway</div>' +
    '<div style="font-size: 13px; color: #555;">900 Pelham Parkway South, Bronx, New York 10462</div>' +
    '<div style="font-size: 13px; color: #555;">(718) 812-1701 &bull; office@bronxjewishcenter.org &bull; www.bronxjewishcenter.org</div>' +
    '</div>' +
    '<p>Dear ' + escapeHtml(name) + ',</p>' +
    '<p>Thank you for your generous gift of <strong>' + escapeHtml(amountStr) + '</strong> to Bronx Jewish Center&rsquo;s Marching Forward campaign, received on ' + escapeHtml(when) + '.</p>' +
    '<p>Bronx Jewish Center, Tax ID ' + TAX_ID + '. No goods or services were provided in exchange for your gift.</p>' +
    '<p>With gratitude,<br>Bronx Jewish Center</p>' +
    '</div>'
  );
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}
