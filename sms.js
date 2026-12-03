// Dedicated SMS adapter for HydroGuard.
//
// SMS is intentionally kept separate from Brevo email. Brevo is used for
// transactional email only; outgoing text messages go through Textbee, which
// pushes them to a registered Android phone over its SIM.
//
// Required environment variables:
//   TEXTBEE_API_KEY    API key from https://app.textbee.dev (free plan works)
// Optional:
//   TEXTBEE_DEVICE_ID  Which registered phone sends. Defaults to the default device.
//   TEXTBEE_BASE_URL   API base; defaults to https://api.textbee.dev/api/v1

const TEXTBEE_BASE_URL = (process.env.TEXTBEE_BASE_URL || 'https://api.textbee.dev/api/v1').replace(/\/+$/, '');
const TEXTBEE_API_KEY = process.env.TEXTBEE_API_KEY;
const TEXTBEE_DEVICE_ID = process.env.TEXTBEE_DEVICE_ID;

function isSmsConfigured() {
    return Boolean(TEXTBEE_API_KEY);
}

// Normalize a number to E.164. Philippine numbers (09xxxxxxxxx, 639xxxxxxxxx,
// 9xxxxxxxxx) become +639xxxxxxxxx; anything else is passed through with a
// leading "+" so Textbee can deliver internationally.
function normalizePhoneNumber(raw) {
    if (!raw) return null;

    let number = String(raw).trim().replace(/[\s\-().]/g, '');
    if (!number) return null;

    if (number.startsWith('00')) number = '+' + number.slice(2);

    if (number.startsWith('+')) return number;

    if (number.startsWith('09') && number.length === 11) {
        return '+63' + number.slice(1);
    }
    if (number.startsWith('63') && number.length === 12) {
        return '+' + number;
    }
    if (number.startsWith('9') && number.length === 10) {
        return '+63' + number;
    }

    return '+' + number;
}

// Send one SMS. Never throws: callers get { ok, ... } so a single bad number
// cannot abort a broadcast.
async function sendSms(recipient, message, options = {}) {
    if (!isSmsConfigured()) {
        return { ok: false, skipped: true, error: 'Textbee is not configured (set TEXTBEE_API_KEY)' };
    }

    const to = normalizePhoneNumber(recipient);
    if (!to) {
        return { ok: false, error: 'Missing or invalid recipient number' };
    }

    const payload = {
        recipients: [to],
        message: String(message || '')
    };

    const deviceId = options.deviceId || TEXTBEE_DEVICE_ID;
    if (deviceId) payload.deviceId = deviceId;

    try {
        const response = await fetch(`${TEXTBEE_BASE_URL}/gateway/send-sms`, {
            method: 'POST',
            headers: {
                'x-api-key': TEXTBEE_API_KEY,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(payload)
        });

        const data = await response.json().catch(() => ({}));

        if (response.ok) {
            return {
                ok: true,
                to,
                batchId: data && data.data ? data.data.smsBatchId : undefined,
                response: data
            };
        }

        return {
            ok: false,
            to,
            status: response.status,
            error: (data && (data.error || data.message)) || `HTTP ${response.status}`,
            response: data
        };
    } catch (err) {
        return { ok: false, to, error: err.message };
    }
}

module.exports = { sendSms, normalizePhoneNumber, isSmsConfigured };
