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
globalThis.postMessage = (m) => { if (m.kind === "error") process.exit(3); };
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

// Keep a single transform per stream. In particular the VP8 delta follows
// the keyframe on the same SSRC and uses the worker's next frame counter.
async function transform(direction, items) {
    const output = new Array(items.length);
    await Promise.all([false, true].map(video => new Promise(resolve => {
        const positions = items.flatMap((item, i) => Boolean(item.type) === video ? [i] : []);
        if (!positions.length) return resolve();
        const readableStream = new ReadableStream({
            start(controller) {
                for (const i of positions) {
                    const item = items[i];
                    const frame = {
                        timestamp: 1000 + (video ? 3000 : 960) * i,
                        data: Uint8Array.from(item.data).buffer,
                        getMetadata: () => ({synchronizationSource: video ? 2 : 1,
                            mimeType: video ? 'video/VP8' : 'audio/opus'}),
                    };
                    if (video) frame.type = item.type;
                    controller.enqueue(frame);
                }
            }
        });
        let done = 0;
        const writableStream = new WritableStream({
            write(frame) {
                output[positions[done++]] = Array.from(new Uint8Array(frame.data));
                if (done === positions.length) resolve();
            }
        });
        send(direction, {participantIdentity, trackId: direction + (video ? 'video' : 'audio'),
            readableStream, writableStream, codec: video ? 'vp8' : undefined});
    })));
    return output;
}

const encoded = await transform('encode', input.raw);
const decoded = await transform('decode', input.sealed);
clearTimeout(timeout);
process.stdout.write(JSON.stringify({encoded, decoded}));
