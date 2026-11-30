require('dotenv').config({ path: require('path').join(__dirname, '.env') });

const { SerialPort } = require('serialport');
const { ReadlineParser } = require('@serialport/parser-readline');

const PORT_NAME = process.env.SERIAL_PORT || 'COM10';
const BAUD_RATE = parseInt(process.argv[2], 10) || 9600;
const SERVER_URL = process.env.SERVER_URL || `http://localhost:${process.env.PORT || 3000}/api/water-level`;
const DEVICE_API_KEY = process.env.DEVICE_API_KEY || '';

if (!DEVICE_API_KEY) {
    console.warn('⚠️ DEVICE_API_KEY is not set in .env — the server will reject sensor readings.');
}

const port = new SerialPort({
    path: PORT_NAME,
    baudRate: BAUD_RATE
});

const parser = port.pipe(new ReadlineParser({ delimiter: '\n' }));

let latestDistance = null;
let latestStatus = null;
let receivedAnyData = false;

port.on('open', () => {
    console.log(`Connected to Arduino on ${PORT_NAME} (${BAUD_RATE} baud)...`);
    // Release DTR/RTS so CP210x/ESP32 boards are not held in reset
    port.set({ dtr: false, rts: false }, (setErr) => {
        if (setErr) console.warn('Warning: could not set DTR/RTS:', setErr.message);
    });
    console.log('Waiting for sensor data... (Tip: If using ESP32/115200 baud, run: node arduino-bridge.js 115200)');

    setTimeout(() => {
        if (!receivedAnyData) {
            console.warn(`⚠️ No serial data received from ${PORT_NAME} after 5s.`);
            console.warn('   Check: (1) Correct baud rate (9600 vs 115200), (2) USB cable/wiring, (3) Sketch uploaded & Serial Monitor closed.');
        }
    }, 5000);
});

port.on('data', (chunk) => {
    if (!receivedAnyData) {
        receivedAnyData = true;
        console.log(`[SERIAL BYTES RECEIVED] ${JSON.stringify(chunk.toString('utf8'))}`);
    }
});

port.on('error', (err) => {
    console.error('Serial port error:', err.message);
    console.log('Tip: I-close ang Serial Monitor sa Arduino IDE kung naka-open.');
});

parser.on('data', async (line) => {
    receivedAnyData = true;
    const cleanLine = line.trim();
    if (!cleanLine) return;

    console.log(`[SERIAL RAW] ${cleanLine}`);

    const distMatch = cleanLine.match(/(?:Water\s*)?Distance:\s*([\d.]+)\s*(?:cm)?/i) || cleanLine.match(/^([\d.]+)$/);
    const statusMatch = cleanLine.match(/STATUS:\s*([A-Z]+)/i);

    if (statusMatch) {
        latestStatus = statusMatch[1].toUpperCase();
    }

    if (distMatch) {
        latestDistance = parseFloat(distMatch[1]);
        try {
            const res = await fetch(SERVER_URL, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Device-Key': DEVICE_API_KEY
                },
                body: JSON.stringify({
                    distance_cm: latestDistance,
                    status: latestStatus
                })
            });
            const data = await res.json();
            const alertNote = data.autoAlertTriggered ? ' | [AUTO-EMAIL TRIGGERED]' : '';
            console.log(`Sent -> Distance: ${latestDistance} cm | Status: ${latestStatus || 'AUTO'}${alertNote}`);
        } catch (err) {
            console.error('Failed to send to server. Siguraduha nga nagdagan ang node server.js:', err.message);
        }
    }
});
