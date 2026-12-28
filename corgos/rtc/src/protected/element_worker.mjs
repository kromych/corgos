// Execute LiveKit 2.23.0's unmodified worker from the pinned Element Call
// fixture. The harness supplies only worker globals and synthetic streams.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const sourceMap = process.argv[2];
const worker = JSON.parse(readFileSync(sourceMap, 'utf8')).sourcesContent[0];
if (createHash('sha256').update(worker).digest('hex') !==
    'c945ad10b420d5afe504d009aa1ad4b723ce4e4b484b2fc7db8061715d66968c') {
    throw Error('wrong Element LiveKit worker');
}
const input = JSON.parse(readFileSync(0, 'utf8'));
const timeout = setTimeout(() => process.exit(2), 8000);
globalThis.self = globalThis;
globalThis.onmessage = undefined;
globalThis.postMessage = (m) => { if (m.kind === 'error') process.exit(3); };
await import('data:text/javascript;base64,' + Buffer.from(worker).toString('base64'));

const participantIdentity = 'synthetic';
function send(kind, data) { onmessage({data: {kind, data}}); }
send('init', {loglevel: 5, keyProviderOptions: {
    sharedKey: false, ratchetSalt: 'LKFrameEncryptionKey', keySize: 128,
    keyringSize: 256, ratchetWindowSize: 10, failureTolerance: 10,
}});
const key = await crypto.subtle.importKey('raw', Uint8Array.from(input.key), 'HKDF', false,
    ['deriveBits', 'deriveKey']);
send('setKey', {participantIdentity, key, keyIndex: input.index, updateCurrentKeyIndex: true});
send('enable', {participantIdentity, enabled: true});

function transform(direction, item, index) {
    return new Promise((resolve) => {
        const frame = {
            timestamp: 1000 + index,
            data: Uint8Array.from(item.data).buffer,
            getMetadata: () => ({synchronizationSource: index + 1,
                mimeType: item.type ? 'video/VP8' : 'audio/opus'}),
        };
        if (item.type) frame.type = item.type;
        const readableStream = new ReadableStream({
            start(controller) { controller.enqueue(frame); controller.close(); }
        });
        const writableStream = new WritableStream({
            write(output) { resolve(Array.from(new Uint8Array(output.data))); }
        });
        send(direction, {participantIdentity, trackId: direction + index,
            readableStream, writableStream, codec: item.type ? 'vp8' : undefined});
    });
}

const encoded = await Promise.all(input.raw.map((r, i) => transform('encode', r, i)));
const decoded = await Promise.all(input.sealed.map((r, i) => transform('decode', r, i)));
clearTimeout(timeout);
process.stdout.write(JSON.stringify({encoded, decoded}));
